package com.omniburp.fuzz;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.HttpSender;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.project.ResultStore;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanContext;
import com.omniburp.settings.AppSettings;
import com.omniburp.tools.Procs;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.io.BufferedOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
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
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Fuzzing orchestrator. Builds raw request templates from captured traffic, writes payload lists,
 * runs ffuf through the Burp proxy and streams its JSON results back into {@link FuzzJob}s.
 * Jobs run in parallel; sniper mode is emulated with one ffuf run per insertion point.
 */
public class FuzzEngine {
    public static final String RESULT_SPLIT = "---- ↑ Request ---- Response ↓ ----";
    private static final long MAX_TOTAL = 1_000_000;
    /** The native engine keeps every response for analysis, so it is meant for focused runs. */
    private static final int MAX_NATIVE = 20_000;

    private final ApiRepository repo;
    private final AppSettings settings;
    private final Toolchain toolchain;
    /** The jobs of the open project. */
    public final ResultStore<FuzzJob> store;
    private final Consumer<String> log;
    private final HttpSender sender;
    private final ExecutorService pool;

    public FuzzEngine(ApiRepository repo, AppSettings settings, Toolchain toolchain, HttpSender sender, Consumer<String> log) {
        this.log = log;
        this.store = new ResultStore<>("fuzz", FuzzJob.KIND, log);
        this.sender = sender;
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
        PayloadSpec spec = req.payload == null ? new PayloadSpec() : req.payload;
        boolean smart = "SMART".equalsIgnoreCase(spec.type);
        boolean perPoint = smart || (req.pointPayloads != null && !req.pointPayloads.isEmpty());
        if (perPoint && !mode.equals("sniper")) throw new IllegalArgumentException("Smart payloads run in sniper mode (one point at a time)");
        List<String> payloads = perPoint ? List.of() : PayloadGenerator.generate(spec);
        Optional<Path> ffuf = toolchain.ffuf();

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
            job.pathSyntax = req.pathSyntax;
            Map<InsertionPoint, List<SmartPayloads.Probe>> probes = perPoint ? probes(req, spec, smart, pts) : Map.of();
            job.payloadCount = perPoint ? probes.values().stream().mapToInt(List::size).sum() : payloads.size();
            job.sessionTag = ep.latest() == null ? null : ep.latest().sessionTag;
            job.proxy = settings.proxyUrl();
            for (InsertionPoint p : pts) job.points.add(p.label());
            if (pts.isEmpty()) {
                job.status = "failed";
                job.error = "None of the selected insertion points exist on this endpoint";
                job.finishedAt = System.currentTimeMillis();
                store.add(job);
                store.finish(job);
                created.add(job);
                continue;
            }
            job.total = perPoint ? job.payloadCount : switch (job.mode) {
                case "clusterbomb" -> (long) Math.min(Long.MAX_VALUE / 2, Math.pow(payloads.size(), pts.size()));
                case "pitchfork" -> payloads.size();
                default -> (long) payloads.size() * pts.size();
            };
            boolean nativeRun = perPoint || ep.webSocket() || ffuf.isEmpty();
            job.engine = nativeRun ? "native" : "ffuf";
            long limit = nativeRun ? MAX_NATIVE : MAX_TOTAL;
            if (job.total > limit || job.total == 0) {
                job.status = "failed";
                job.error = job.total == 0 ? "No payload applies to the selected insertion points" : "Job would send " + job.total + " requests (limit " + limit + "); reduce payloads or points"
                        + (ffuf.isEmpty() && !ep.webSocket() && !perPoint ? ", or install ffuf from Settings (go install " + Toolchain.FFUF_MODULE + ")" : "");
                job.finishedAt = System.currentTimeMillis();
                store.add(job);
                store.finish(job);
                created.add(job);
                continue;
            }
            job.templatePreview = InsertionPoints.render(InsertionPoints.baseRequest(ep), pts, p -> InsertionPoints.PREVIEW_MARKER, null);
            store.add(job);
            created.add(job);
            int threads = req.threads != null ? req.threads : settings.get().threads;
            int rate = req.rate != null ? req.rate : settings.get().rate;
            if (nativeRun) {
                if (ffuf.isEmpty() && !perPoint && !ep.webSocket()) job.warn("ffuf is not installed; using the built-in engine.");
                pool.submit(() -> runNative(job, ep, pts, probes, payloads, req.rules, perPoint || req.encode, threads, rate));
            } else {
                pool.submit(() -> run(job, ep, pts, payloads, req.rules, ffuf.get(), threads, rate));
            }
        }
        if (created.isEmpty()) throw new IllegalArgumentException("No matching endpoints");
        return created;
    }

    /** Saves a job with its exchanges once nothing about it changes any more. */
    private void finish(FuzzJob job) {
        if (store.saves() && job.workDir != null) {
            try {
                Path zip = pack(job);
                if (zip != null) store.attach(job.id, ".zip", zip);
                deleteDir(job.workDir);
                job.workDir = null;
            } catch (IOException e) {
                log.accept("The responses of " + job.id + " could not be saved: " + e.getMessage());
            }
        }
        store.finish(job);
    }

    /** One archive instead of thousands of small files, holding the exchange of every result. */
    private static Path pack(FuzzJob job) throws IOException {
        Map<String, Path> files = new LinkedHashMap<>();
        Set<String> wanted = new HashSet<>();
        synchronized (job) {
            for (FuzzJob.Result r : job.results) if (!Text.blank(r.resultFile)) wanted.add(r.resultFile);
        }
        try (Stream<Path> dirs = Files.list(job.workDir)) {
            for (Path d : dirs.filter(Files::isDirectory).toList()) {
                try (Stream<Path> l = Files.list(d)) {
                    l.filter(f -> wanted.contains(f.getFileName().toString())).forEach(f -> files.putIfAbsent(f.getFileName().toString(), f));
                }
            }
        }
        if (files.isEmpty()) return null;
        Path zip = job.workDir.resolve("responses.zip");
        // not Files.newOutputStream: a cancelled job's thread is interrupted, which would close it
        try (ZipOutputStream out = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(zip.toFile()), 1 << 16))) {
            for (var e : files.entrySet()) {
                out.putNextEntry(new ZipEntry(e.getKey()));
                try (var in = new FileInputStream(e.getValue().toFile())) {
                    in.transferTo(out);
                }
                out.closeEntry();
            }
        }
        return zip;
    }

    /** The exchange of a saved result. */
    private String unpack(String jobId, String name) {
        Path zip = store.attached(jobId, ".zip");
        if (zip == null || Text.blank(name) || !Files.isRegularFile(zip)) return null;
        try (ZipFile z = new ZipFile(zip.toFile())) {
            ZipEntry e = z.getEntry(name);
            return e == null ? null : new String(z.getInputStream(e).readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.accept("The responses of " + jobId + " could not be read: " + e.getMessage());
            return null;
        }
    }

    private void run(FuzzJob job, Endpoint ep, List<InsertionPoint> pts, List<String> payloads, MatchRules rules,
                     Path ffuf, int threads, int rate) {
        if (job.cancelled) {
            job.status = "cancelled";
            finish(job);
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
            FuzzAnalyzer.finish(job);
            finishWarnings(job, s);
            job.status = job.cancelled ? "cancelled" : (job.status.equals("failed") ? "failed" : "done");
        } catch (Throwable t) {
            job.status = job.cancelled ? "cancelled" : "failed";
            job.error = t.getMessage() == null ? t.toString() : t.getMessage();
        } finally {
            job.finishedAt = System.currentTimeMillis();
            job.process = null;
            finish(job);
        }
    }

    // ------------------------------------------------------------------ native engine

    private Map<InsertionPoint, List<SmartPayloads.Probe>> probes(FuzzRequest req, PayloadSpec spec, boolean smart, List<InsertionPoint> pts) {
        Map<InsertionPoint, List<SmartPayloads.Probe>> out = new LinkedHashMap<>();
        List<String> shared = !smart && (!Text.blank(spec.custom) || !spec.wordlists.isEmpty()) ? PayloadGenerator.generate(spec) : List.of();
        for (InsertionPoint p : pts) {
            List<SmartPayloads.Probe> l = new ArrayList<>();
            List<String> own = req.pointPayloads == null ? null : req.pointPayloads.get(p.key);
            if (own != null) for (String v : own) l.add(SmartPayloads.Probe.of("custom", v));
            for (String v : shared) l.add(SmartPayloads.Probe.of("custom", v));
            if (smart) l.addAll(SmartPayloads.build(p, spec.sets, repo));
            out.put(p, l);
        }
        return out;
    }

    private record Shot(List<InsertionPoint> points, List<String> values, SmartPayloads.Probe probe, String run) {}

    private static List<Shot> shots(FuzzJob job, List<InsertionPoint> pts, Map<InsertionPoint, List<SmartPayloads.Probe>> probes, List<String> payloads) {
        List<Shot> out = new ArrayList<>();
        if (!probes.isEmpty()) {
            probes.forEach((p, l) -> l.forEach(x -> out.add(new Shot(List.of(p), List.of(x.value()), x, p.label()))));
        } else if (job.mode.equals("sniper")) {
            for (InsertionPoint p : pts) for (String v : payloads) out.add(new Shot(List.of(p), List.of(v), null, p.label()));
        } else if (job.mode.equals("pitchfork")) {
            for (String v : payloads) out.add(new Shot(pts, Collections.nCopies(pts.size(), v), null, "multi"));
        } else {
            for (long i = 0; i < job.total; i++) {
                List<String> vs = new ArrayList<>();
                long n = i;
                for (int k = 0; k < pts.size(); k++) {
                    vs.add(payloads.get((int) (n % payloads.size())));
                    n /= payloads.size();
                }
                out.add(new Shot(pts, vs, null, "multi"));
            }
        }
        return out;
    }

    /** Sends every request through OmniBurp's own sender, keeping bodies for {@link FuzzAnalyzer}. */
    private void runNative(FuzzJob job, Endpoint ep, List<InsertionPoint> pts, Map<InsertionPoint, List<SmartPayloads.Probe>> probes,
                           List<String> payloads, MatchRules rules, boolean encode, int threads, int rate) {
        if (job.cancelled) {
            job.status = "cancelled";
            finish(job);
            return;
        }
        job.status = "running";
        job.startedAt = System.currentTimeMillis();
        ExecutorService workers = null;
        try {
            job.workDir = Files.createTempDirectory("omniburp-fuzz-" + job.id);
            Path outDir = job.workDir.resolve("responses-0");
            Files.createDirectories(outDir);
            RawRequest base = InsertionPoints.baseRequest(ep);
            HttpSender.Target target = ScanContext.target(ep);
            RawResponse baseline = null;
            String untouched = InsertionPoints.render(base, List.of(), null, "fuzz");
            // twice: the first request often pays for connection setup, which would hide time-based differences
            for (int i = 0; i < 2 && !job.cancelled; i++) baseline = send(target, untouched);
            if (baseline != null) {
                FuzzJob.Result b = new FuzzJob.Result();
                measure(b, baseline);
                b.run = "baseline";
                job.baseline = b;
            }
            RawResponse reference = baseline;
            List<Shot> shots = shots(job, pts, probes, payloads);
            boolean explicit = !Text.blank(rules.matchStatus) || !Text.blank(rules.matchSize) || !Text.blank(rules.matchRegex);
            AtomicInteger next = new AtomicInteger();
            AtomicInteger errors = new AtomicInteger();
            String[] lastError = new String[1];
            long started = System.nanoTime();
            int n = Math.max(1, Math.min(ep.webSocket() ? 8 : 32, Math.min(threads, shots.size())));
            workers = Executors.newFixedThreadPool(n, r -> {
                Thread t = new Thread(r, "omniburp-fuzz-send");
                t.setDaemon(true);
                return t;
            });
            for (int w = 0; w < n; w++) {
                workers.submit(() -> {
                    int i;
                    while (!job.cancelled && (i = next.getAndIncrement()) < shots.size()) {
                        Shot s = shots.get(i);
                        try {
                            if (rate > 0) {
                                long due = started + i * 1_000_000_000L / rate - System.nanoTime();
                                if (due > 0) Thread.sleep(due / 1_000_000, (int) (due % 1_000_000));
                            }
                            fire(job, base, target, s, rules, explicit, encode, reference, outDir, i);
                        } catch (InterruptedException e) {
                            return;
                        } catch (Exception e) {
                            errors.incrementAndGet();
                            lastError[0] = e.getClass().getSimpleName() + ": " + e.getMessage();
                        }
                        synchronized (job) {
                            job.sent++;
                        }
                    }
                });
            }
            workers.shutdown();
            while (!workers.awaitTermination(200, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                if (job.cancelled) workers.shutdownNow();
            }
            FuzzAnalyzer.finish(job);
            if (!explicit) {
                synchronized (job) {
                    job.matched = 0;
                    for (FuzzJob.Result r : job.results) {
                        r.matched = r.score > 0;
                        if (r.matched) job.matched++;
                    }
                }
            }
            if (errors.get() > 0) job.warn(errors.get() + " request(s) got no response. Last error: " + lastError[0]);
            if (job.results.isEmpty() && !job.cancelled) throw new IllegalStateException(lastError[0] == null ? "No responses" : "No responses — " + lastError[0]);
            job.status = job.cancelled ? "cancelled" : "done";
        } catch (Throwable t) {
            job.status = job.cancelled ? "cancelled" : "failed";
            job.error = t.getMessage() == null ? t.toString() : t.getMessage();
        } finally {
            if (workers != null) workers.shutdownNow();
            job.finishedAt = System.currentTimeMillis();
            finish(job);
        }
    }

    private RawResponse send(HttpSender.Target target, String rendered) throws Exception {
        long t0 = System.nanoTime();
        RawResponse r = sender.send(target, RawRequest.parse(rendered).toRaw());
        if (r.durationMs == 0) r.durationMs = (System.nanoTime() - t0) / 1_000_000;
        return r;
    }

    static boolean isPathSyntax(String v) {
        return v.matches("(?:[\\w.~;=,:@!$&+/-]|%[0-9A-Fa-f]{2})+") && !v.matches("(?:.*/)?\\.\\.(?:/.*)?");
    }

    private void fire(FuzzJob job, RawRequest base, HttpSender.Target target, Shot s, MatchRules rules, boolean explicit, boolean encode,
                      RawResponse baseline, Path outDir, int index) throws Exception {
        String raw = InsertionPoints.render(base, s.points, p -> {
            String v = s.values.get(s.points.indexOf(p));
            return !encode || job.pathSyntax && p.location == ParamLocation.PATH && isPathSyntax(v) ? v : Probes.encode(base, p, v);
        }, "fuzz");
        RawResponse resp = send(target, raw);
        FuzzJob.Result r = new FuzzJob.Result();
        measure(r, resp);
        r.run = s.run;
        r.url = target.baseUrl() + RawRequest.parse(raw).target;
        for (int k = 0; k < s.points.size(); k++) r.payload.put(s.points.get(k).label(), s.values.get(k));
        r.original = s.points.get(0).original;
        if (s.probe != null) {
            r.set = s.probe.set();
            r.pair = s.probe.pair();
            r.truth = s.probe.truth();
        }
        if (filtered(rules, r, resp.body)) return;
        r.resultFile = index + ".txt";
        Files.writeString(outDir.resolve(r.resultFile), RawRequest.parse(raw).toRaw() + "\n" + RESULT_SPLIT + "\n\n" + Text.truncate(resp.toRaw(), 300_000), StandardCharsets.UTF_8);
        FuzzAnalyzer.inspect(r, resp, baseline, s.values.get(0), s.probe);
        r.matched = explicit ? rules.matches(r.status, r.length, () -> resp.body) : r.score > 0;
        tagCrossSession(job, r);
        job.addResult(r);
    }

    private static boolean filtered(MatchRules rules, FuzzJob.Result r, String body) {
        if (!Text.blank(rules.filterStatus) && MatchRules.inRanges(rules.filterStatus, r.status)) return true;
        if (!Text.blank(rules.filterSize) && MatchRules.inRanges(rules.filterSize, r.length)) return true;
        return !Text.blank(rules.filterRegex) && body != null && java.util.regex.Pattern.compile(rules.filterRegex).matcher(body).find();
    }

    private static void measure(FuzzJob.Result r, RawResponse resp) {
        String b = resp.body == null ? "" : resp.body;
        r.status = resp.status;
        r.length = b.getBytes(StandardCharsets.UTF_8).length;
        r.words = b.chars().filter(c -> c == ' ').count() + 1;
        r.lines = b.chars().filter(c -> c == '\n').count() + 1;
        r.contentType = resp.header("Content-Type");
        r.redirect = resp.header("Location");
        r.durationMs = resp.durationMs;
    }

    private void runFfuf(FuzzJob job, Path ffuf, String template, String proto, Path words, Map<String, String> keywords,
                         String mode, String runLabel, MatchRules rules, Set<String> payloadSet, int threads, int rate,
                         AppSettings.Data s, int runIdx) throws Exception {
        Path reqFile = job.workDir.resolve("request-" + runIdx + ".txt");
        StringBuilder own = new StringBuilder();
        for (var h : settings.programHeaders()) own.append("\r\n").append(h.name).append(": ").append(h.value);
        int eol = template.indexOf("\r\n");
        Files.writeString(reqFile, template.substring(0, eol) + own + template.substring(eol), StandardCharsets.UTF_8);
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

    /** Newest first; {@code limit} 0 returns all. */
    public ArrayNode summaries(int limit) {
        return Json.arr().addAll(store.summaries(limit));
    }

    public FuzzJob get(String id) {
        return store.get(id);
    }

    /** Requests a job has sent; 0 when it is not a fuzz job. */
    public long sent(String id) {
        ObjectNode s = store.summary(id);
        return s == null ? 0 : s.path("sent").asLong();
    }

    /** Request/response for one result, read from ffuf's output directory. */
    public ObjectNode detail(String jobId, int idx) {
        FuzzJob job = store.get(jobId);
        if (job == null) throw new IllegalArgumentException("Unknown job");
        FuzzJob.Result r = job.result(idx);
        if (r == null) throw new IllegalArgumentException("Unknown result");
        ObjectNode o = (ObjectNode) Json.valueToTree(r);
        String all = null;
        Path work = job.workDir;
        if (work != null) {
            try (Stream<Path> dirs = Files.list(work)) {
                for (Path d : dirs.filter(Files::isDirectory).toList()) {
                    all = readResultFile(d, r.resultFile);
                    if (all != null) break;
                }
            } catch (IOException ignored) {
                // work dir gone
            }
        }
        if (all == null) all = unpack(jobId, r.resultFile);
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
        for (FuzzJob j : store.live()) {
            if (!j.id.equals(id)) continue;
            j.cancelled = true;
            Procs.kill(j.process);
            if (j.status.equals("queued")) j.status = "cancelled";
            return true;
        }
        return false;
    }

    public void shutdown() {
        List<FuzzJob> running = store.live();
        for (FuzzJob j : running) {
            j.cancelled = true;
            Procs.kill(j.process);
        }
        pool.shutdownNow();
        ResultStore.await(pool);
        store.close();
        for (FuzzJob j : store.saves() ? running : store.list()) deleteDir(j.workDir);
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
