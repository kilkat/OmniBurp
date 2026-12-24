package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.model.Endpoint;
import com.omniburp.util.Json;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Works alongside the operator's browsing: audits newly captured code and recommends tests for new endpoints. It is off until
 * switched on, for this session only, and never sends a request to a target; but code and traffic go to the model's provider.
 */
public final class AiWatcher {
    private static final int BATCH_ENDPOINTS = 12;
    private static final int BATCH_UNITS = 28;

    private final OmniBurpCore core;
    private final AiOrchestrator ai;
    private final Set<String> advised = new HashSet<>();
    private final ArrayDeque<Long> started = new ArrayDeque<>();
    private ScheduledExecutorService timer;
    private ObjectNode config;
    private String error;
    private int failures;
    /** The run whose outcome was looked at last. */
    private AiRun judged;
    private long codeVersion = -1;
    private long repoVersion = -1;
    private long quietSince;
    /** Shortened by tests. */
    long tickMs = 4000;
    long quietMs = 15_000;

    AiWatcher(OmniBurpCore core, AiOrchestrator ai) {
        this.core = core;
        this.ai = ai;
    }

    /** {@code b}: the fields of a run (provider, model …) plus audit, advise and perHour. */
    public synchronized ObjectNode start(JsonNode b) {
        if (!b.path("authorized").asBoolean(false)) throw new IllegalArgumentException("Confirm that you are authorized to test the targets");
        if (!b.path("audit").asBoolean(false) && !b.path("advise").asBoolean(false)) throw new IllegalArgumentException("Choose what to do automatically: audit code, recommend tests, or both");
        stop();
        config = b.deepCopy();
        config.remove(List.of("endpointIds", "scope", "again", "allowDestructive"));
        config.put("allowExternal", false).put("verify", false).put("allowSource", false).put("maxMinutes", 45);
        config.put("perHour", Math.max(1, Math.min(60, b.path("perHour").asInt(12))));
        error = null;
        failures = 0;
        codeVersion = repoVersion = -1;
        quietSince = System.currentTimeMillis();
        // what earlier sessions already asked about is not paid for again
        advised.clear();
        for (ObjectNode r : ai.store.summaries(0)) {
            if (r.path("mode").asText().equals("advise") && !List.of("failed", "cancelled", "paused").contains(r.path("status").asText())) r.path("endpointIds").forEach(n -> advised.add(n.asText()));
        }
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "omniburp-ai-watch");
            t.setDaemon(true);
            return t;
        });
        timer.scheduleWithFixedDelay(this::tick, tickMs, tickMs, TimeUnit.MILLISECONDS);
        return view();
    }

    public synchronized ObjectNode stop() {
        if (timer != null) timer.shutdownNow();
        timer = null;
        ai.forgetAuto();
        return view();
    }

    public synchronized ObjectNode view() {
        ObjectNode o = Json.obj().put("on", timer != null);
        if (config != null) {
            o.put("audit", config.path("audit").asBoolean()).put("advise", config.path("advise").asBoolean()).put("perHour", config.path("perHour").asInt())
                    .put("provider", config.path("provider").asText()).put("model", config.path("model").asText()).put("runsLastHour", recent());
        }
        if (error != null) o.put("error", error);
        if (timer != null && ai.autoWait() > 0) o.put("waitsUntil", ai.autoWait());
        return o;
    }

    private int recent() {
        long hour = System.currentTimeMillis() - 3_600_000;
        while (!started.isEmpty() && started.peek() < hour) started.poll();
        return started.size();
    }

    private void tick() {
        try {
            work();
        } catch (Throwable t) {
            synchronized (this) {
                error = t.getMessage() == null ? t.toString() : t.getMessage();
                if (++failures >= 3) stop();   // e.g. the CLI is gone or signed out
            }
        }
    }

    private synchronized void work() {
        if (timer == null || ai.busy() || core.code.busy()) return;
        AiRun last = ai.lastAuto();
        if (last != null && last != judged) {
            judged = last;
            // paused here means: at a limit that does not end by itself
            boolean paused = last.status.equals("paused");
            if (paused || last.status.equals("failed")) {
                error = paused ? last.pauseNote : last.error;
                if (++failures >= 3) {
                    stop();
                    return;
                }
            } else if (last.status.equals("done")) {
                failures = 0;
                error = null;
            }
        }
        long now = System.currentTimeMillis();
        // wait for a page to finish loading, so that its scripts and calls are looked at together
        if (codeVersion != core.code.version() || repoVersion != core.repo.version()) {
            codeVersion = core.code.version();
            repoVersion = core.repo.version();
            quietSince = now;
        }
        if (now - quietSince < quietMs || recent() >= config.path("perHour").asInt()) return;
        if (config.path("audit").asBoolean() && ai.pendingUnits() > 0) {
            launch(config.deepCopy().put("mode", "audit").put("maxUnits", BATCH_UNITS));
            return;
        }
        if (!config.path("advise").asBoolean()) return;
        List<String> fresh = new ArrayList<>();
        for (Endpoint e : core.repo.endpoints()) {
            if (fresh.size() >= BATCH_ENDPOINTS) break;
            if (Boolean.TRUE.equals(e.inScope) && !e.kind.equals("static") && !e.kind.equals("preflight") && !advised.contains(e.id)) fresh.add(e.id);
        }
        if (fresh.isEmpty()) return;
        ObjectNode b = config.deepCopy().put("mode", "advise");
        b.set("endpointIds", Json.valueToTree(fresh));
        launch(b);
        advised.addAll(fresh);
    }

    private void launch(ObjectNode b) {
        ai.submit(b, true);
        started.add(System.currentTimeMillis());
    }
}
