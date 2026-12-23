package com.omniburp.fuzz;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.model.Header;
import com.omniburp.net.RawResponse;
import com.omniburp.scan.Probes;
import com.omniburp.util.Json;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;

/**
 * Reads fuzz responses the way a tester would: against the untouched request (baseline) and against each other. Each result gets
 * named signals and a score, so a few interesting responses stand out of thousands.
 */
public final class FuzzAnalyzer {
    private static final int OTHER_OBJECT = 40;

    private FuzzAnalyzer() {}

    /** Signals visible in one response. {@code probe} may be null (user-supplied payloads). */
    static void inspect(FuzzJob.Result r, RawResponse resp, RawResponse baseline, String payload, SmartPayloads.Probe probe) {
        String body = resp.body == null ? "" : resp.body;
        String base = baseline == null || baseline.body == null ? "" : baseline.body;
        String set = probe == null ? "" : probe.set();
        StringBuilder head = new StringBuilder();
        for (Header h : resp.headers) head.append(h.name).append(": ").append(h.value).append('\n');
        String type = String.valueOf(resp.header("Content-Type")).toLowerCase(Locale.ROOT);

        if (probe != null && probe.expect() != null) {
            String hay = set.equals("crlf") ? head.toString() : body;
            Matcher m = probe.expect().matcher(hay);
            // a payload echoed back verbatim contains no computed marker, so a match is an evaluation (or an unencoded reflection)
            if (m.find() && !probe.expect().matcher(set.equals("crlf") ? "" : base).find()) {
                if (set.equals("xss")) {
                    if (type.contains("html")) r.signal("reflected-html", 70, Probes.snippet(hay, m.start(), m.end()));
                    else r.signal("reflected", 8, Probes.snippet(hay, m.start(), m.end()));
                } else {
                    r.signal("confirmed:" + set, 95, Probes.snippet(hay, m.start(), m.end()));
                }
            }
        }
        signature(r, "sql-error", 80, Probes.SQL_ERRORS, body, base);
        signature(r, "template-error", 60, Probes.TEMPLATE_ERRORS, body, base);
        signature(r, "deserialization-error", 50, Probes.DESER_ERRORS, body, base);
        signature(r, "stack-trace", 40, Probes.STACK_TRACES, body, base);
        String location = resp.header("Location");
        if (location != null && location.matches("(?i)^(https?:)?[/\\\\]{0,2}" + SmartPayloads.REDIRECT_HOST.replace(".", "\\.") + ".*")) {
            r.signal("open-redirect", 75, "Location: " + location);
        }
        r.bodyKey = com.omniburp.util.Text.shortId(payload.isEmpty() ? body : body.replace(payload, ""));
        if (baseline == null) return;
        if (resp.durationMs >= baseline.durationMs + 3500) r.signal("slow", 45, resp.durationMs + " ms (baseline " + baseline.durationMs + " ms)");
        if (resp.status >= 500 && baseline.status < 500) r.signal("server-error", 30, "HTTP " + baseline.status + " → " + resp.status);
        else if (resp.status / 100 != baseline.status / 100) r.signal("status-change", 8, "HTTP " + baseline.status + " → " + resp.status);
        if (set.equals("idor") && ok(resp.status) && ok(baseline.status) && !body.equals(base) && body.length() > 2) {
            double sim = com.omniburp.idor.Similarity.score(base, body);
            boolean echo = body.replace(payload, "").equals(base.replace(String.valueOf(r.original), ""));
            if (!echo && sim > 0.2) r.signal("other-object", OTHER_OBJECT, "a different object of the same shape was returned (similarity " + String.format(Locale.ROOT, "%.2f", sim) + ")");
        }
    }

    private static boolean ok(int status) {
        return status >= 200 && status < 300;
    }

    private static void signature(FuzzJob.Result r, String name, int score, List<java.util.regex.Pattern> patterns, String body, String base) {
        String m = Probes.newMatch(patterns, body, base);
        if (m != null) r.signal(name, score, m);
    }

    private static String shape(FuzzJob.Result r) {
        return r.status + "|" + r.words + "|" + r.lines + "|" + r.length / 32;
    }

    /** Signals that need the whole result set: rare response shapes and true / false pairs. Call once the job has finished. */
    static void finish(FuzzJob job) {
        synchronized (job) {
            Map<String, Map<String, Integer>> shapes = new HashMap<>();
            Map<String, Integer> perRun = new HashMap<>();
            for (FuzzJob.Result r : job.results) {
                shapes.computeIfAbsent(r.run, k -> new HashMap<>()).merge(shape(r), 1, Integer::sum);
                perRun.merge(r.run, 1, Integer::sum);
            }
            Map<String, FuzzJob.Result> yes = new HashMap<>();
            for (FuzzJob.Result r : job.results) if (r.pair != null && r.truth) yes.put(r.run + "|" + r.pair, r);
            FuzzJob.Result base = job.baseline;
            // several unrelated ids giving the same answer means "no such object", not somebody else's data
            Map<String, Integer> same = new HashMap<>();
            for (FuzzJob.Result r : job.results) if (r.signals.contains("other-object")) same.merge(r.run + "|" + r.bodyKey, 1, Integer::sum);
            for (FuzzJob.Result r : job.results) if (same.getOrDefault(r.run + "|" + r.bodyKey, 0) > 1) r.drop("other-object", OTHER_OBJECT);
            for (FuzzJob.Result r : job.results) {
                int n = shapes.get(r.run).get(shape(r)), total = perRun.get(r.run);
                if (total >= 8 && n <= Math.max(1, total / 20) && (base == null || !shape(r).equals(shape(base)))) {
                    r.signal("rare-response", 12, n + " of " + total + " responses look like this");
                }
                if (r.pair != null && !r.truth && base != null) {
                    FuzzJob.Result t = yes.get(r.run + "|" + r.pair);
                    boolean trueLikeBase = t != null && t.status == base.status && close(t.length, base.length);
                    if (trueLikeBase && (r.status != base.status || !close(r.length, base.length)) && r.status < 500) {
                        r.signal("boolean-diff", 65, "true condition matches the original response (" + t.length + " B), false condition differs ("
                                + r.status + ", " + r.length + " B)");
                    }
                }
                if (r.tags.contains("cross-session") && (r.bodyKey == null || r.signals.contains("other-object"))) r.signal("cross-session", 70, "the id belongs to another captured session");
            }
        }
    }

    private static boolean close(long a, long b) {
        return Math.abs(a - b) <= Math.max(2, Math.max(a, b) / 50);
    }

    /** Compact report: response clusters and the highest-scoring results. */
    public static ObjectNode report(FuzzJob job, int limit) {
        ObjectNode o = Json.obj();
        synchronized (job) {
            if (job.baseline != null) {
                o.putObject("baseline").put("status", job.baseline.status).put("length", job.baseline.length).put("words", job.baseline.words)
                        .put("ms", job.baseline.durationMs);
            }
            Map<String, List<FuzzJob.Result>> clusters = new LinkedHashMap<>();
            for (FuzzJob.Result r : job.results) clusters.computeIfAbsent(r.run + "|" + shape(r), k -> new ArrayList<>()).add(r);
            List<List<FuzzJob.Result>> cs = new ArrayList<>(clusters.values());
            cs.sort(Comparator.comparingInt((List<FuzzJob.Result> c) -> c.size()).reversed());
            ArrayNode ca = o.putArray("clusters");
            for (List<FuzzJob.Result> c : cs.subList(0, Math.min(12, cs.size()))) {
                FuzzJob.Result f = c.get(0);
                ca.addObject().put("point", f.run).put("count", c.size()).put("status", f.status).put("length", f.length).put("words", f.words)
                        .put("example", String.join(" | ", f.payload.values()));
            }
            List<FuzzJob.Result> top = new ArrayList<>(job.results);
            top.removeIf(r -> r.score <= 0);
            top.sort(Comparator.comparingInt((FuzzJob.Result r) -> r.score).reversed());
            o.put("interesting", top.size());
            ArrayNode a = o.putArray("anomalies");
            for (FuzzJob.Result r : top.subList(0, Math.min(limit, top.size()))) {
                ObjectNode n = a.addObject();
                n.put("index", r.idx).put("point", r.run).put("payload", String.join(" | ", r.payload.values())).put("score", r.score);
                n.set("signals", Json.valueToTree(r.signals));
                n.put("evidence", r.evidence).put("status", r.status).put("length", r.length).put("ms", r.durationMs);
            }
        }
        return o;
    }
}
