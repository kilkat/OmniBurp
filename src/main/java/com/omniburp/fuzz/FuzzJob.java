package com.omniburp.fuzz;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.project.ResultStore;
import com.omniburp.util.Json;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** One fuzzing job: a single endpoint fuzzed through ffuf (possibly several ffuf runs for sniper mode). */
public class FuzzJob {
    public static final int MAX_RESULTS = 50_000;

    public String id;
    public String endpointId;
    public String label;
    public String method;
    public String host;
    public String path;
    public String mode;
    transient boolean pathSyntax;
    /** "ffuf" or "native" (OmniBurp's own sender: WebSockets, smart payloads, or ffuf missing). */
    public String engine = "ffuf";
    /** The untouched request's response, when the engine measured one. */
    public Result baseline;
    public List<String> points = new ArrayList<>();
    public int payloadCount;
    public long total;
    public volatile long sent;
    public volatile long matched;
    public String status = "queued";
    public String error;
    public List<String> warnings = new ArrayList<>();
    public List<String> commands = new ArrayList<>();
    public String templatePreview;
    public String sessionTag;
    public String proxy;
    public long createdAt = System.currentTimeMillis();
    public long startedAt;
    public long finishedAt;
    public Map<String, Integer> statusCounts = new TreeMap<>();
    public List<Result> results = new ArrayList<>();
    public List<String> stderrTail = new ArrayList<>();

    @JsonIgnore
    public transient volatile Process process;
    @JsonIgnore
    public transient volatile boolean cancelled;
    @JsonIgnore
    public transient Path workDir;

    /** A single ffuf response. */
    public static class Result {
        public int idx;
        public String run;                                  // insertion point label (sniper) or "multi"
        public Map<String, String> payload = new LinkedHashMap<>();
        public int status;
        public long length;
        public long words;
        public long lines;
        public String contentType;
        public String redirect;
        public String url;
        public long durationMs;
        public boolean matched;
        public List<String> tags = new ArrayList<>();
        /** What stands out about the response, see {@link FuzzAnalyzer}. */
        public List<String> signals = new ArrayList<>();
        public int score;
        public String evidence;
        public String set;
        @JsonIgnore
        transient String pair;
        @JsonIgnore
        transient boolean truth;
        @JsonIgnore
        transient String original;
        /** Fingerprint of the body without the payload; equal ones mean the server answered the same thing. */
        @JsonIgnore
        transient String bodyKey;
        @JsonIgnore
        public transient String resultFile;

        void drop(String name, int points) {
            if (!signals.remove(name)) return;
            score = Math.max(0, score - points);
            if (score == 0) evidence = null;
        }

        void signal(String name, int points, String why) {
            if (signals.contains(name)) return;
            signals.add(name);
            if (points >= score) evidence = why;
            score += points;
        }
    }

    public synchronized void addResult(Result r) {
        statusCounts.merge(String.valueOf(r.status), 1, Integer::sum);
        if (r.matched) matched++;
        if (results.size() < MAX_RESULTS) {
            r.idx = results.size();
            results.add(r);
        }
    }

    public synchronized Result result(int idx) {
        return idx >= 0 && idx < results.size() ? results.get(idx) : null;
    }

    public synchronized void warn(String w) {
        if (!warnings.contains(w)) warnings.add(w);
    }

    public synchronized void stderr(String line) {
        stderrTail.add(line);
        while (stderrTail.size() > 60) stderrTail.remove(0);
    }

    public boolean finished() {
        return status.equals("done") || status.equals("failed") || status.equals("cancelled");
    }

    public synchronized ObjectNode summary() {
        ObjectNode o = Json.obj();
        o.put("id", id);
        o.put("endpointId", endpointId);
        o.put("label", label);
        o.put("method", method);
        o.put("host", host);
        o.put("path", path);
        o.put("mode", mode);
        o.put("engine", engine);
        o.put("interesting", results.stream().filter(r -> r.score > 0).count());
        o.set("points", Json.valueToTree(points));
        o.put("payloadCount", payloadCount);
        o.put("total", total);
        o.put("sent", sent);
        o.put("matched", matched);
        o.put("results", results.size());
        o.put("status", status);
        if (error != null) o.put("error", error);
        o.set("warnings", Json.valueToTree(warnings));
        o.set("statusCounts", Json.valueToTree(statusCounts));
        o.put("createdAt", createdAt);
        o.put("startedAt", startedAt);
        o.put("finishedAt", finishedAt);
        o.put("proxy", proxy);
        return o;
    }

    /** How jobs are saved with their project. The exchanges are in an archive next to the job, see {@link FuzzEngine#detail}. */
    static final ResultStore.Kind<FuzzJob> KIND = new ResultStore.Kind<>() {
        @Override
        public String id(FuzzJob j) {
            return j.id;
        }

        @Override
        public ObjectNode summary(FuzzJob j) {
            return j.summary();
        }

        @Override
        public ObjectNode save(FuzzJob j) {
            synchronized (j) {
                ObjectNode o = (ObjectNode) Json.valueToTree(j);
                for (int i = 0; i < j.results.size(); i++) ((ObjectNode) o.path("results").get(i)).put("file", j.results.get(i).resultFile);
                return o;
            }
        }

        @Override
        public FuzzJob load(ObjectNode o) {
            FuzzJob j = Json.convert(o, FuzzJob.class);
            for (int i = 0; i < j.results.size(); i++) j.results.get(i).resultFile = o.path("results").path(i).path("file").asText(null);
            return j;
        }

        @Override
        public void interrupted(FuzzJob j) {
            if (j.finished()) return;
            j.warn(ResultStore.INTERRUPTED);
            j.finishedAt = Math.max(j.startedAt, j.finishedAt);
            j.status = "cancelled";
        }
    };

    /** Full view; {@code onlyMatched} limits results to matched ones, {@code q} filters by text. */
    public synchronized ObjectNode view(boolean onlyMatched, String q, int limit) {
        ObjectNode o = summary();
        o.set("commands", Json.valueToTree(commands));
        o.put("templatePreview", templatePreview);
        o.put("sessionTag", sessionTag);
        o.set("stderrTail", Json.valueToTree(stderrTail));
        ArrayNode arr = o.putArray("items");
        String needle = q == null ? null : q.toLowerCase();
        int shown = 0, eligible = 0;
        List<Result> ordered = new ArrayList<>(results);
        if (results.stream().anyMatch(r -> r.score > 0)) ordered.sort(java.util.Comparator.comparingInt((Result r) -> r.score).reversed());
        for (Result r : ordered) {
            if (onlyMatched && !r.matched) continue;
            if (needle != null && !needle.isBlank()) {
                String hay = (r.payload + " " + r.status + " " + r.length + " " + r.url + " " + r.tags + " " + r.signals).toLowerCase();
                if (!hay.contains(needle)) continue;
            }
            eligible++;
            if (shown < limit) {
                arr.add(Json.valueToTree(r));
                shown++;
            }
        }
        o.put("eligible", eligible);
        o.put("truncated", eligible > shown);
        return o;
    }
}
