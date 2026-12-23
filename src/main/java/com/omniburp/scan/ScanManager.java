package com.omniburp.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.model.Endpoint;
import com.omniburp.project.ResultStore;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/** Registry of scan checks and runner of scan jobs (checks run one after another inside a job). */
public class ScanManager {
    private final ScanServices services;
    private final Map<String, ScanCheck> checks = new LinkedHashMap<>();
    /** The scans of the open project. */
    public final ResultStore<ScanJob> store;
    private final ExecutorService pool;

    public ScanManager(ScanServices services, Consumer<String> log) {
        this.services = services;
        this.store = new ResultStore<>("scans", ScanJob.KIND, log);
        AtomicInteger n = new AtomicInteger();
        pool = Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, "omniburp-scan-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    public ScanServices services() {
        return services;
    }

    public synchronized void register(ScanCheck c) {
        checks.put(c.id(), c);
    }

    public synchronized ScanCheck check(String id) {
        return checks.get(id);
    }

    public synchronized List<ScanCheck> checks() {
        return List.copyOf(checks.values());
    }

    /** Check metadata for the dashboard, including availability and option specs. */
    public ArrayNode catalog() {
        ArrayNode a = Json.arr();
        for (ScanCheck c : checks()) {
            ObjectNode o = a.addObject();
            o.put("id", c.id());
            o.put("name", c.name());
            o.put("category", c.category());
            o.put("description", c.description());
            o.put("engine", c.engine());
            o.put("optIn", c.optIn());
            String why;
            try {
                why = c.unavailable();
            } catch (RuntimeException e) {
                why = e.getMessage();
            }
            o.put("available", why == null);
            if (why != null) o.put("unavailable", why);
            o.set("options", Json.valueToTree(c.options()));
        }
        return a;
    }

    /** Counts, per check, how many of the given endpoints it applies to. */
    public ObjectNode applicability(List<String> endpointIds) {
        ObjectNode o = Json.obj();
        List<Endpoint> eps = resolve(endpointIds, false);
        for (ScanCheck c : checks()) {
            int n = 0;
            for (Endpoint e : eps) if (safeApplies(c, e)) n++;
            o.put(c.id(), n);
        }
        return o;
    }

    public ScanJob submit(JsonNode body) {
        List<String> ids = new ArrayList<>();
        body.path("endpointIds").forEach(n -> ids.add(n.asText()));
        List<String> checkIds = new ArrayList<>();
        body.path("checks").forEach(n -> checkIds.add(n.asText()));
        if (checkIds.isEmpty()) throw new IllegalArgumentException("Select at least one check");
        List<Endpoint> eps = resolve(ids, true);
        if (eps.isEmpty()) throw new IllegalArgumentException("Select at least one target endpoint");
        ScanJob job = new ScanJob();
        job.id = "scan-" + Text.randomToken(4);
        job.targets = eps.size();
        List<ScanCheck> selected = new ArrayList<>();
        for (String id : checkIds) {
            ScanCheck c = check(id);
            if (c == null) throw new IllegalArgumentException("Unknown check: " + id);
            if (selected.contains(c)) continue;
            selected.add(c);
            ScanJob.CheckRun r = new ScanJob.CheckRun();
            r.id = c.id();
            r.name = c.name();
            r.engine = c.engine();
            r.category = c.category();
            job.checks.add(r);
        }
        job.label = selected.size() == 1 ? selected.get(0).name() + " · " + eps.size() + " endpoint(s)"
                : selected.size() + " checks · " + eps.size() + " endpoint(s)";
        JsonNode options = body.path("options");
        store.add(job);
        pool.submit(() -> run(job, selected, eps, options));
        return job;
    }

    private void run(ScanJob job, List<ScanCheck> selected, List<Endpoint> eps, JsonNode options) {
        job.status = "running";
        job.startedAt = System.currentTimeMillis();
        try {
            for (int i = 0; i < selected.size(); i++) {
                ScanCheck c = selected.get(i);
                ScanJob.CheckRun r = job.checks.get(i);
                if (job.cancelled) {
                    r.status = "cancelled";
                    continue;
                }
                String why;
                try {
                    why = c.unavailable();
                } catch (RuntimeException e) {
                    why = e.getMessage();
                }
                if (why != null) {
                    r.status = "skipped";
                    r.note = why;
                    job.addLog("[" + c.id() + "] skipped: " + why);
                    continue;
                }
                List<Endpoint> targets = eps.stream().filter(e -> safeApplies(c, e)).toList();
                r.targets = targets.size();
                r.endpointIds = targets.stream().map(e -> e.id).toList();
                if (targets.isEmpty()) {
                    r.status = "skipped";
                    r.note = "No applicable endpoint among the selected targets";
                    continue;
                }
                r.status = "running";
                r.startedAt = System.currentTimeMillis();
                try {
                    c.run(new ScanContext(job, r, c, targets, options.path(c.id()), services));
                    r.status = job.cancelled ? "cancelled" : "done";
                } catch (Throwable t) {
                    r.status = job.cancelled ? "cancelled" : "failed";
                    r.error = t.getClass().getSimpleName() + ": " + t.getMessage();
                    job.addLog("[" + c.id() + "] failed: " + r.error);
                } finally {
                    r.finishedAt = System.currentTimeMillis();
                }
            }
            job.status = job.cancelled ? "cancelled" : "done";
        } catch (Throwable t) {
            job.status = "failed";
            job.error = t.getClass().getSimpleName() + ": " + t.getMessage();
        } finally {
            job.finishedAt = System.currentTimeMillis();
            job.processes.clear();
            store.finish(job);
        }
    }

    private static boolean safeApplies(ScanCheck c, Endpoint e) {
        try {
            return c.appliesTo(e);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    private List<Endpoint> resolve(List<String> ids, boolean withSamples) {
        List<Endpoint> out = new ArrayList<>();
        for (String id : ids) {
            Endpoint e = services.repo().get(id);
            if (e != null && (!withSamples || e.latest() != null)) out.add(e);
        }
        return out;
    }

    public ScanJob get(String id) {
        return store.get(id);
    }

    /** All scans, newest first. */
    public List<ScanJob> list() {
        return store.list();
    }

    /** Newest first; {@code limit} 0 returns all. */
    public ArrayNode summaries(int limit) {
        return Json.arr().addAll(store.summaries(limit));
    }

    /** Requests a scan has sent; 0 when it is not a scan. */
    public int requests(String id) {
        ObjectNode s = store.summary(id);
        return s == null ? 0 : s.path("requests").asInt();
    }

    public boolean cancel(String id) {
        for (ScanJob j : store.live()) {
            if (!j.id.equals(id)) continue;
            j.cancel();
            if (j.status.equals("queued")) j.status = "cancelled";
            return true;
        }
        return false;
    }

    public void shutdown() {
        store.live().forEach(ScanJob::cancel);
        pool.shutdownNow();
        ResultStore.await(pool);
        store.close();
    }
}
