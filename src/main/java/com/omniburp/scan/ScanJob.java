package com.omniburp.scan;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.project.ResultStore;
import com.omniburp.tools.Procs;
import com.omniburp.util.Json;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** A scan: several checks over a set of endpoints, with one merged findings list. */
public class ScanJob {
    public static final int MAX_LOG = 600;
    public static final int MAX_FINDINGS = 20_000;

    public String id;
    public String label;
    public String status = "queued";   // queued, running, done, failed, cancelled
    public String error;
    public long createdAt = System.currentTimeMillis();
    public long startedAt;
    public long finishedAt;
    public int targets;
    public final AtomicInteger requests = new AtomicInteger();
    public final List<CheckRun> checks = new ArrayList<>();
    public final List<Finding> findings = new ArrayList<>();
    public final List<String> log = new ArrayList<>();
    public final List<String> warnings = new ArrayList<>();
    public final List<String> commands = new ArrayList<>();

    @JsonIgnore
    public transient volatile boolean cancelled;
    @JsonIgnore
    public final transient Set<Process> processes = ConcurrentHashMap.newKeySet();
    @JsonIgnore
    private final transient AtomicInteger findingSeq = new AtomicInteger();

    /** Progress of one check inside the scan. */
    public static class CheckRun {
        public String id;
        public String name;
        public String engine;
        public String category;
        public String status = "queued";  // queued, running, done, skipped, failed, cancelled
        public String note;
        public String error;
        public int targets;
        public int done;
        public int findings;
        public int requests;
        public long startedAt;
        public long finishedAt;
        /** The endpoints the check was run against, for reports. */
        @JsonIgnore
        public transient volatile List<String> endpointIds = List.of();
    }

    public boolean finished() {
        return status.equals("done") || status.equals("failed") || status.equals("cancelled");
    }

    public synchronized void addLog(String line) {
        if (line == null) return;
        log.add(line.length() > 2000 ? line.substring(0, 2000) + "…" : line);
        while (log.size() > MAX_LOG) log.remove(0);
    }

    public synchronized void warn(String w) {
        if (!warnings.contains(w)) warnings.add(w);
    }

    public synchronized void command(String c) {
        commands.add(c);
    }

    public synchronized void addFinding(Finding f) {
        if (findings.size() >= MAX_FINDINGS) return;
        f.id = "f" + findingSeq.incrementAndGet();
        findings.add(f);
    }

    public void cancel() {
        cancelled = true;
        for (Process p : processes) Procs.kill(p);
    }

    public synchronized ObjectNode summary() {
        ObjectNode o = Json.obj();
        o.put("id", id);
        o.put("label", label);
        o.put("status", status);
        if (error != null) o.put("error", error);
        o.put("createdAt", createdAt);
        o.put("startedAt", startedAt);
        o.put("finishedAt", finishedAt);
        o.put("targets", targets);
        o.put("requests", requests.get());
        o.put("findings", findings.size());
        Map<String, Integer> sev = new LinkedHashMap<>();
        for (String s : Finding.SEVERITIES) sev.put(s, 0);
        for (Finding f : findings) sev.merge(f.severity, 1, Integer::sum);
        o.set("severities", Json.valueToTree(sev));
        o.set("checks", Json.valueToTree(checks));
        o.set("warnings", Json.valueToTree(warnings));
        return o;
    }

    /** Full view; findings sorted by severity, optionally filtered. Request/response bodies are omitted. */
    public synchronized ObjectNode full(String severity, String check, String q) {
        ObjectNode o = summary();
        String needle = q == null ? null : q.toLowerCase(Locale.ROOT);
        List<Finding> list = new ArrayList<>(findings);
        list.sort(Comparator.comparingInt((Finding f) -> Finding.rank(f.severity)).thenComparing(f -> f.check));
        ArrayNode a = o.putArray("items");
        for (Finding f : list) {
            if (severity != null && !severity.isBlank() && !severity.equals(f.severity)) continue;
            if (check != null && !check.isBlank() && !check.equals(f.check)) continue;
            if (needle != null && !needle.isBlank()) {
                String hay = (f.title + " " + f.url + " " + f.location + " " + f.evidence + " " + f.checkName).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            ObjectNode n = (ObjectNode) Json.valueToTree(f);
            n.remove("request");
            n.remove("response");
            a.add(n);
        }
        o.set("log", Json.valueToTree(log));
        o.set("commands", Json.valueToTree(commands));
        return o;
    }

    // ------------------------------------------------------------------ saving

    /** How scans are saved with their project. */
    static final ResultStore.Kind<ScanJob> KIND = new ResultStore.Kind<>() {
        @Override
        public String id(ScanJob j) {
            return j.id;
        }

        @Override
        public ObjectNode summary(ScanJob j) {
            return j.summary();
        }

        @Override
        public ObjectNode save(ScanJob j) {
            synchronized (j) {
                ObjectNode o = (ObjectNode) Json.valueToTree(j);
                for (int i = 0; i < j.checks.size(); i++) ((ObjectNode) o.path("checks").get(i)).set("endpointIds", Json.valueToTree(j.checks.get(i).endpointIds));
                return o;
            }
        }

        @Override
        public ScanJob load(ObjectNode o) {
            ScanJob j = Json.convert(o, ScanJob.class);
            for (int i = 0; i < j.checks.size(); i++) {
                List<String> ids = new ArrayList<>();
                o.path("checks").path(i).path("endpointIds").forEach(n -> ids.add(n.asText()));
                j.checks.get(i).endpointIds = List.copyOf(ids);
            }
            return j;
        }

        @Override
        public void interrupted(ScanJob j) {
            if (j.finished()) return;
            j.warn(ResultStore.INTERRUPTED);
            for (CheckRun r : j.checks) if (r.status.equals("running") || r.status.equals("queued")) r.status = "cancelled";
            j.finishedAt = Math.max(j.startedAt, j.finishedAt);
            j.status = "cancelled";
        }
    };

    public synchronized Finding finding(String fid) {
        for (Finding f : findings) if (f.id.equals(fid)) return f;
        return null;
    }

    public synchronized List<Finding> findingsCopy() {
        return Collections.unmodifiableList(new ArrayList<>(findings));
    }
}
