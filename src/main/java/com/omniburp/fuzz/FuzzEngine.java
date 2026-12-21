package com.omniburp.fuzz;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.settings.AppSettings;
import com.omniburp.tools.Procs;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/**
 * Fuzzing orchestrator. Builds raw request templates from captured traffic, writes payload lists,
 * runs ffuf through the Burp proxy and streams its JSON results back into {@link FuzzJob}s.
 * Jobs run in parallel; sniper mode is emulated with one ffuf run per insertion point.
 */
public class FuzzEngine {
    public static final String RESULT_SPLIT = "---- ↑ Request ---- Response ↓ ----";
    private static final int MAX_JOBS = 40;
    private static final long MAX_TOTAL = 1_000_000;

    private final ApiRepository repo;
    private final AppSettings settings;
    private final Toolchain toolchain;
    private final Map<String, FuzzJob> jobs = Collections.synchronizedMap(new LinkedHashMap<>());
    private final ExecutorService pool;

    public FuzzEngine(ApiRepository repo, AppSettings settings, Toolchain toolchain) {
        this.repo = repo;
        this.settings = settings;
        this.toolchain = toolchain;
        AtomicInteger n = new AtomicInteger();
        this.pool = Executors.newFixedThreadPool(4, r -> {
            Thread t = new Thread(r, "omniburp-fuzz-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    /** Insertion point candidates for an endpoint. */
    public List<InsertionPoint> insertionPoints(String endpointId) {
        Endpoint ep = repo.get(endpointId);
        if (ep == null) throw new IllegalArgumentException("Unknown endpoint " + endpointId);
        return InsertionPoints.compute(ep);
    }

    /** Template preview with ${fuzz} markers. */
    public String preview(String endpointId, List<String> pointKeys) {
        Endpoint ep = repo.get(endpointId);
        if (ep == null) throw new IllegalArgumentException("Unknown endpoint " + endpointId);
        List<InsertionPoint> pts = select(InsertionPoints.compute(ep), pointKeys);
        return InsertionPoints.render(InsertionPoints.baseRequest(ep), pts, p -> InsertionPoints.PREVIEW_MARKER, null);
    }

    private static List<InsertionPoint> select(List<InsertionPoint> all, List<String> keys) {
        Set<String> want = new HashSet<>(keys == null ? List.of() : keys);
        List<InsertionPoint> out = new ArrayList<>();
        for (InsertionPoint p : all) if (want.contains(p.key)) out.add(p);
        return out;
    }

    public List<FuzzJob> submit(FuzzRequest req) {
        if (req.endpointIds == null || req.endpointIds.isEmpty()) throw new IllegalArgumentException("Select at least one target endpoint");
        if (req.points == null || req.points.isEmpty()) throw new IllegalArgumentException("Select at least one insertion point");
        req.rules = req.rules == null ? new MatchRules() : req.rules;
        req.rules.validate();
        String mode = req.mode == null ? "sniper" : req.mode.toLowerCase(Locale.ROOT);
        if (!Set.of("sniper", "clusterbomb", "pitchfork").contains(mode)) throw new IllegalArgumentException("Unknown mode " + req.mode);
        List<String> payloads = PayloadGenerator.generate(req.payload == null ? new PayloadSpec() : req.payload);
        Path ffuf = toolchain.ffuf().orElseThrow(() -> new IllegalStateException(
                "ffuf not found. Install it from Settings (go install " + Toolchain.FFUF_MODULE + ") or set its path."));

        List<FuzzJob> created = new ArrayList<>();
        for (String id : req.endpointIds) {
            Endpoint ep = repo.get(id);
            if (ep == null) continue;
            List<InsertionPoint> pts = select(InsertionPoints.compute(ep), req.points);
            FuzzJob job = new FuzzJob();
            job.id = "fz-" + Text.randomToken(4);
            job.endpointId = ep.id;
            job.method = ep.method;
            job.host = ep.host;
            job.path = ep.path;
            job.label = ep.method + " " + ep.host + ep.path;
            job.mode = pts.size() <= 1 ? "sniper" : mode;
            job.payloadCount = payloads.size();
            job.sessionTag = ep.latest() == null ? null : ep.latest().sessionTag;
            job.proxy = settings.proxyUrl();
            for (InsertionPoint p : pts) job.points.add(p.label());
            if (pts.isEmpty()) {
                job.status = "failed";
                job.error = "None of the selected insertion points exist on this endpoint";
                job.finishedAt = System.currentTimeMillis();
                put(job);
                created.add(job);
                continue;
            }
            job.total = switch (job.mode) {
                case "clusterbomb" -> (long) Math.min(Long.MAX_VALUE / 2, Math.pow(payloads.size(), pts.size()));
                case "pitchfork" -> payloads.size();
                default -> (long) payloads.size() * pts.size();
            };
            if (job.total > MAX_TOTAL) {
                job.status = "failed";
                job.error = "Job would send " + job.total + " requests (limit " + MAX_TOTAL + "); reduce payloads or points";
                job.finishedAt = System.currentTimeMillis();
                put(job);
                created.add(job);
                continue;
            }
            job.templatePreview = InsertionPoints.render(InsertionPoints.baseRequest(ep), pts, p -> InsertionPoints.PREVIEW_MARKER, null);
            put(job);
            created.add(job);
            int threads = req.threads != null ? req.threads : settings.get().threads;
            int rate = req.rate != null ? req.rate : settings.get().rate;
            pool.submit(() -> run(job, ep, pts, payloads, req.rules, ffuf, threads, rate));
        }
        if (created.isEmpty()) throw new IllegalArgumentException("No matching endpoints");
        return created;
    }

    private void put(FuzzJob job) {
        synchronized (jobs) {
            jobs.put(job.id, job);
            while (jobs.size() > MAX_JOBS) {
                String victim = null;
                for (var e : jobs.entrySet()) {
                    if (e.getValue().finished()) {
                        victim = e.getKey();
                        break;
                    }
                }
                if (victim == null) break;
                FuzzJob removed = jobs.remove(victim);
                deleteDir(removed.workDir);
            }
        }
    }

    private void run(FuzzJob job, Endpoint ep, List<InsertionPoint> pts, List<String> payloads, MatchRules rules,
                     Path ffuf, int threads, int rate) {
        if (job.cancelled) {
            job.status = "cancelled";
            return;
        }
        job.status = "running";
        job.startedAt = System.currentTimeMillis();
        try {
            AppSettings.Data s = settings.get();
            if (s.proxyEnabled && !reachable(s.proxyHost, s.proxyPort)) {
                throw new IllegalStateException("Burp proxy " + s.proxyHost + ":" + s.proxyPort
                        + " is not reachable. Open Settings → Auto-detect Burp port, or disable proxy routing.");
            }
            if (s.proxyEnabled && !com.omniburp.settings.BurpProxyDetector.isBurp(s.proxyHost, s.proxyPort)) {
                job.warn("The proxy at " + s.proxyHost + ":" + s.proxyPort + " does not identify as Burp Suite. If responses hang or "
                        + "all fail, use Settings → Auto-detect Burp port.");
            }
            job.workDir = Files.createTempDirectory("omniburp-fuzz-" + job.id);
            Path words = job.workDir.resolve("payloads.txt");
            Files.write(words, payloads, StandardCharsets.UTF_8);
            Set<String> payloadSet = new HashSet<>(payloads);
            RawRequest base = InsertionPoints.baseRequest(ep);
            String proto = ep.scheme == null ? "https" : ep.scheme;

            if (job.mode.equals("sniper")) {
                int i = 0;
                for (InsertionPoint p : pts) {
                    if (job.cancelled) break;
                    String tpl = InsertionPoints.render(base, List.of(p), x -> "FUZZ", "ffuf");
                    Map<String, String> kw = new LinkedHashMap<>();
                    kw.put("FUZZ", p.label());
                    runFfuf(job, ffuf, tpl, proto, words, kw, "clusterbomb", p.label(), rules, payloadSet, threads, rate, s, i++);
                }
            } else {
                Map<String, String> kw = new LinkedHashMap<>();
                Map<InsertionPoint, String> markers = new LinkedHashMap<>();
                int n = 1;
                for (InsertionPoint p : pts) {
                    markers.put(p, "FUZZ" + n);
                    kw.put("FUZZ" + n, p.label());
                    n++;
                }
                String tpl = InsertionPoints.render(base, pts, markers::get, "ffuf");
                runFfuf(job, ffuf, tpl, proto, words, kw, job.mode, "multi", rules, payloadSet, threads, rate, s, 0);
            }
            finishWarnings(job, s);
            job.status = job.cancelled ? "cancelled" : (job.status.equals("failed") ? "failed" : "done");
        } catch (Throwable t) {
            job.status = job.cancelled ? "cancelled" : "failed";
            job.error = t.getMessage() == null ? t.toString() : t.getMessage();
        } finally {
            job.finishedAt = System.currentTimeMillis();
            job.process = null;
        }
    }

    private void runFfuf(FuzzJob job, Path ffuf, String template, String proto, Path words, Map<String, String> keywords,
                         String mode, String runLabel, MatchRules rules, Set<String> payloadSet, int threads, int rate,
                         AppSettings.Data s, int runIdx) throws Exception {
        Path reqFile = job.workDir.resolve("request-" + runIdx + ".txt");
        Files.writeString(reqFile, template, StandardCharsets.UTF_8);
        Path outDir = job.workDir.resolve("responses-" + runIdx);
        Files.createDirectories(outDir);
        List<String> cmd = new ArrayList<>();
        cmd.add(ffuf.toString());
        cmd.add("-request");
        cmd.add(reqFile.toString());
        cmd.add("-request-proto");
        cmd.add(proto);
        for (String k : keywords.keySet()) {
            cmd.add("-w");
            cmd.add(words + ":" + k);
        }
        if (keywords.size() > 1) {
            cmd.add("-mode");
            cmd.add(mode);
        }
        cmd.addAll(rules.ffufArgs());
        cmd.add("-t");
        cmd.add(String.valueOf(Math.max(1, threads)));
        if (rate > 0) {
            cmd.add("-rate");
            cmd.add(String.valueOf(rate));
        }
        cmd.add("-timeout");
        cmd.add(String.valueOf(s.timeoutSec));
        if (s.proxyEnabled) {
            cmd.add("-x");
            cmd.add("http://" + s.proxyHost + ":" + s.proxyPort);
        }
        cmd.add("-od");
        cmd.add(outDir.toString());
        cmd.add("-json");
        cmd.add("-noninteractive");
        cmd.add("-s");
        synchronized (job) {
            job.commands.add(Procs.display(cmd));
        }
        Process p = Procs.stream(cmd, job.workDir,
                line -> onLine(job, line, keywords, runLabel, rules, payloadSet, outDir),
                job::stderr);
        job.process = p;
        int exit = p.waitFor();
        // let the stdout pump drain
        Thread.sleep(150);
        if (exit != 0 && !job.cancelled) {
            String tail = String.join("\n", job.stderrTail);
            job.warn("ffuf run '" + runLabel + "' exited with code " + exit + (tail.isBlank() ? "" : ": " + Text.truncate(tail, 600)));
            if (job.results.isEmpty()) {
                job.status = "failed";
                job.error = "ffuf exited with code " + exit + (tail.isBlank() ? "" : " — " + Text.truncate(tail, 600));
            }
        }
        // re-evaluate regex matchers for results whose file was not yet written at stream time
        if (rules.needsBody()) {
            synchronized (job) {
                long m = 0;
                for (FuzzJob.Result r : job.results) {
                    if (r.run.equals(runLabel)) r.matched = rules.matches(r.status, r.length, () -> readResponse(outDir, r.resultFile));
                    if (r.matched) m++;
                }
                job.matched = m;
            }
        }
    }

    private void onLine(FuzzJob job, String line, Map<String, String> keywords, String runLabel, MatchRules rules,
                        Set<String> payloadSet, Path outDir) {
        String t = line.trim();
        if (!t.startsWith("{")) {
            if (!t.isEmpty()) job.stderr(t);
            return;
        }
        JsonNode n = Json.tryTree(t);
        if (n == null || !n.has("status")) return;
        FuzzJob.Result r = new FuzzJob.Result();
        r.run = runLabel;
        JsonNode input = n.path("input");
        for (var e : keywords.entrySet()) {
            String raw = input.path(e.getKey()).asText("");
            r.payload.put(e.getValue(), decodeInput(raw, payloadSet));
        }
        r.status = n.path("status").asInt();
        r.length = n.path("length").asLong();
        r.words = n.path("words").asLong();
        r.lines = n.path("lines").asLong();
        r.contentType = n.path("content-type").asText(null);
        r.redirect = n.path("redirectlocation").asText("");
        if (r.redirect.isEmpty()) r.redirect = null;
        r.url = n.path("url").asText(null);
        r.durationMs = n.path("duration").asLong() / 1_000_000L;   // ffuf reports nanoseconds
        r.resultFile = n.path("resultfile").asText(null);
        r.matched = rules.matches(r.status, r.length, () -> readResponse(outDir, r.resultFile));
        tagCrossSession(job, r);
        job.sent++;
        job.addResult(r);
    }

    /** ffuf's -json emits input values base64-encoded; tolerate both encodings. */
    public static String decodeInput(String raw, Set<String> payloads) {
        if (payloads.contains(raw)) return raw;
        try {
            String d = new String(Base64.getDecoder().decode(raw), StandardCharsets.UTF_8);
            if (payloads.contains(d)) return d;
            if (!d.chars().anyMatch(c -> c < 0x20 && c != '\t' && c != '\n' && c != '\r') && !d.contains("\uFFFD")) return d;
        } catch (IllegalArgumentException ignored) {
            // not base64
        }
        return raw;
    }

    private void tagCrossSession(FuzzJob job, FuzzJob.Result r) {
        if (r.status < 200 || r.status >= 300) return;
        for (String v : r.payload.values()) {
            Set<String> owners = repo.sessionsForValue(v);
            if (owners.isEmpty()) continue;
            boolean foreign = owners.stream().anyMatch(o -> !o.equals(job.sessionTag) && !o.equals("anon"));
            if (foreign && (job.sessionTag == null || !owners.contains(job.sessionTag))) {
                r.tags.add("cross-session");
                r.tags.add("owner:" + String.join("|", owners));
                return;
            }
        }
    }

    private void finishWarnings(FuzzJob job, AppSettings.Data s) {
        Map<String, Integer> sc;
        synchronized (job) {
            sc = new LinkedHashMap<>(job.statusCounts);
            if (!job.cancelled && !job.status.equals("failed")) job.sent = Math.max(job.sent, job.total);
        }
        int total = sc.values().stream().mapToInt(Integer::intValue).sum();
        if (total == 0) {
            if (!job.status.equals("failed")) job.warn("ffuf returned no responses (all filtered, or the target was unreachable).");
            return;
        }
        if (sc.size() == 1) {
            String only = sc.keySet().iterator().next();
            int code = Integer.parseInt(only);
            if (code == 404 || code >= 500) {
                job.warn("All " + total + " responses returned " + only + ". If the original request works in Burp, "
                        + "check that the proxy port (" + s.proxyHost + ":" + s.proxyPort + ") matches Burp's listener "
                        + "(Settings → Auto-detect) and that the target is reachable.");
            }
        }
        long gw = sc.entrySet().stream().filter(e -> e.getKey().equals("502") || e.getKey().equals("503") || e.getKey().equals("504"))
                .mapToLong(Map.Entry::getValue).sum();
        if (gw * 2 > total) job.warn("Most responses are gateway errors (502/503/504) — the proxy could not reach the target.");
        if (job.matched == 0) job.warn("No responses matched the match rules — use 'Show all' to inspect every response.");
    }

    private static boolean reachable(String host, int port) {
        try (Socket so = new Socket()) {
            so.connect(new InetSocketAddress(host, port), 800);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private static String readResultFile(Path dir, String name) {
        if (name == null || name.isBlank() || dir == null) return null;
        try {
            Path f = dir.resolve(name).normalize();
            if (!f.startsWith(dir) || !Files.isRegularFile(f)) return null;
            return Files.readString(f, StandardCharsets.UTF_8);
        } catch (Exception e) {
            try {
                return new String(Files.readAllBytes(dir.resolve(name)), StandardCharsets.ISO_8859_1);
            } catch (Exception e2) {
                return null;
            }
        }
    }

    private static String readResponse(Path dir, String name) {
        String all = readResultFile(dir, name);
        if (all == null) return null;
        int i = all.indexOf(RESULT_SPLIT);
        return i >= 0 ? all.substring(i + RESULT_SPLIT.length()).stripLeading() : all;
    }

    // ------------------------------------------------------------------ queries

    public List<FuzzJob> list() {
        synchronized (jobs) {
            List<FuzzJob> l = new ArrayList<>(jobs.values());
            l.sort(Comparator.comparingLong((FuzzJob j) -> j.createdAt).reversed());
            return l;
        }
    }

    public ArrayNode summaries() {
        ArrayNode a = Json.arr();
        for (FuzzJob j : list()) a.add(j.summary());
        return a;
    }

    public FuzzJob get(String id) {
        return jobs.get(id);
    }

    /** Request/response for one result, read from ffuf's output directory. */
    public ObjectNode detail(String jobId, int idx) {
        FuzzJob job = jobs.get(jobId);
        if (job == null) throw new IllegalArgumentException("Unknown job");
        FuzzJob.Result r = job.result(idx);
        if (r == null) throw new IllegalArgumentException("Unknown result");
        ObjectNode o = (ObjectNode) Json.valueToTree(r);
        String all = null;
        if (job.workDir != null) {
            try (Stream<Path> dirs = Files.list(job.workDir)) {
                for (Path d : dirs.filter(Files::isDirectory).toList()) {
                    all = readResultFile(d, r.resultFile);
                    if (all != null) break;
                }
            } catch (IOException ignored) {
                // work dir gone
            }
        }
        if (all != null) {
            int i = all.indexOf(RESULT_SPLIT);
            o.put("request", i >= 0 ? all.substring(0, i).strip() : "");
            o.put("response", Text.truncate(i >= 0 ? all.substring(i + RESULT_SPLIT.length()).strip() : all, 200_000));
        } else {
            String req = job.templatePreview;
            if (req != null) for (String v : r.payload.values()) req = req.replaceFirst(java.util.regex.Pattern.quote(InsertionPoints.PREVIEW_MARKER), java.util.regex.Matcher.quoteReplacement(v));
            o.put("request", req);
            o.put("response", "(response body not available — ffuf output file missing)");
        }
        return o;
    }

    public boolean cancel(String id) {
        FuzzJob j = jobs.get(id);
        if (j == null) return false;
        j.cancelled = true;
        Procs.kill(j.process);
        if (j.status.equals("queued")) j.status = "cancelled";
        return true;
    }

    public void clearFinished() {
        synchronized (jobs) {
            var it = jobs.values().iterator();
            while (it.hasNext()) {
                FuzzJob j = it.next();
                if (j.finished()) {
                    deleteDir(j.workDir);
                    it.remove();
                }
            }
        }
    }

    public void shutdown() {
        for (FuzzJob j : list()) {
            j.cancelled = true;
            Procs.kill(j.process);
        }
        pool.shutdownNow();
        for (FuzzJob j : list()) deleteDir(j.workDir);
    }

    private static void deleteDir(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (Stream<Path> w = Files.walk(dir)) {
            w.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // locked file on Windows
                }
            });
        } catch (IOException ignored) {
            // ignore
        }
    }
}
