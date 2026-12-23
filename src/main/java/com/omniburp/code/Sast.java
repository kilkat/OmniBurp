package com.omniburp.code;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.settings.AppSettings;
import com.omniburp.tools.Procs;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Runs an established static analysis engine (Semgrep / Opengrep, or CodeQL when the operator has it) over the collected code and
 * merges its results. Engines work on a temporary copy, so the operator's source folder is never written to and files that were
 * left out as secret stay out. All of them report in SARIF, which can also be imported from elsewhere.
 */
public final class Sast {
    /** Languages CodeQL can analyse without building the project. */
    private static final Map<String, String> CODEQL = Map.of("js", "javascript", "ts", "javascript", "vue", "javascript", "html", "javascript", "python", "python", "ruby", "ruby", "java", "java", "csharp", "csharp");
    private static final int MAX_RESULTS = 3000;

    /** One analysis. */
    public static final class Run {
        public String engine;
        public String status = "running";   // running, done, failed, cancelled
        public String error;
        public String command;
        public int files;
        public int results;
        public long startedAt = System.currentTimeMillis();
        public long finishedAt;
        public final List<String> log = java.util.Collections.synchronizedList(new ArrayList<>());
        private transient volatile Process process;
        private transient volatile boolean cancelled;

        void log(String line) {
            String s = line.replaceAll("\\u001B\\[[;\\d]*[A-Za-z]", "").trim();
            if (s.isEmpty()) return;
            log.add(Text.truncate(s, 500));
            while (log.size() > 60) log.remove(0);
        }
    }

    private final CodeBase code;
    private final Toolchain tools;
    private final AppSettings settings;
    private final ExecutorService pool = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "omniburp-sast");
        t.setDaemon(true);
        return t;
    });
    private volatile Run last;

    public Sast(CodeBase code, Toolchain tools, AppSettings settings) {
        this.code = code;
        this.tools = tools;
        this.settings = settings;
    }

    public void shutdown() {
        cancel();
        pool.shutdownNow();
    }

    public boolean running() {
        Run r = last;
        return r != null && r.status.equals("running");
    }

    /** Forgets the last analysis when another project is opened; its results stay with the code. */
    public void reset() {
        last = null;
    }

    public Run last() {
        return last;
    }

    /** Engines that can run here. */
    public List<String> engines() {
        List<String> l = new ArrayList<>();
        // CodeQL follows data through functions and files; Semgrep's free edition mostly stays inside one function
        if (tools.codeql().isPresent()) l.add("codeql");
        if (tools.semgrep().isPresent()) l.add("semgrep");
        return l;
    }

    public boolean cancel() {
        Run r = last;
        if (r == null || !r.status.equals("running")) return false;
        r.cancelled = true;
        if (r.process != null) Procs.kill(r.process);
        return true;
    }

    public synchronized Run start(String engine) {
        if (last != null && last.status.equals("running")) throw new IllegalStateException("An analysis is already running");
        List<String> have = engines();
        String e = Text.blank(engine) ? have.isEmpty() ? "" : have.get(0) : engine;
        if (!have.contains(e)) throw new IllegalStateException(Text.blank(engine) ? "No analysis engine is installed; set up CodeQL or Semgrep in Settings" : engine + " is not installed");
        List<CodeFile> files = code.files(f -> !f.library && !Boolean.FALSE.equals(f.inScope));
        if (files.isEmpty()) throw new IllegalArgumentException("There is no code to analyse yet");
        Run r = new Run();
        r.engine = e;
        r.files = files.size();
        last = r;
        pool.execute(() -> run(r, files));
        return r;
    }

    private void run(Run r, List<CodeFile> files) {
        Path dir = null;
        try {
            dir = Files.createTempDirectory("omniburp-code-");
            Path src = Files.createDirectories(dir.resolve("src"));
            Map<String, CodeFile> byPath = new HashMap<>();
            for (CodeFile f : files) {
                String rel = f.id + "/" + fileName(f);
                Path p = src.resolve(rel);
                Files.createDirectories(p.getParent());
                Files.writeString(p, f.text, StandardCharsets.UTF_8);
                byPath.put(rel, f);
            }
            List<JsonNode> reports = r.engine.equals("codeql") ? codeql(r, dir, src, files) : semgrep(r, dir, src);
            if (r.cancelled) {
                r.status = "cancelled";
                return;
            }
            Map<CodeFile, List<CodeHit>> hits = new HashMap<>();
            for (JsonNode s : reports) parse(s, r.engine, uri -> byPath.get(tail(uri)), hits);
            code.sast(r.engine, files, hits);
            r.results = hits.values().stream().mapToInt(List::size).sum();
            r.status = "done";
        } catch (Throwable t) {
            r.error = t.getMessage() == null ? t.toString() : t.getMessage();
            r.status = r.cancelled ? "cancelled" : "failed";
        } finally {
            r.finishedAt = System.currentTimeMillis();
            com.omniburp.scan.checks.ToolRunner.deleteTree(dir);
        }
    }

    /** A plain file name whose extension tells the engine the language. */
    private static String fileName(CodeFile f) {
        String n = f.name.replaceFirst("[?#].*", "").replaceFirst(" \\(inline script \\d+\\)$", ".inline.js").replaceAll(".*[/\\\\→ ]", "").replaceAll("[^A-Za-z0-9._-]", "_");
        if (n.isEmpty() || CodeAnalyzer.language(n) == null) n += f.lang.equals("html") ? ".html" : ".js";
        n = n.replaceAll("(?i)[.-]min\\.(m?js)$", ".$1");   // engines leave out files that are named as minified
        return n.length() > 80 ? n.substring(n.length() - 80) : n;
    }

    /** "…/src/ab12/x.js" → "ab12/x.js" */
    private static String tail(String uri) {
        String u = com.omniburp.net.RawRequest.decode(uri).replace('\\', '/');
        String[] p = u.split("/");
        return p.length < 2 ? u : p[p.length - 2] + "/" + p[p.length - 1];
    }

    private void exec(Run r, List<String> cmd, Path dir, int minutes, Set<Integer> fine) throws Exception {
        r.command = Procs.display(cmd);
        r.log("$ " + Text.truncate(r.command, 400));
        // PYTHONUTF8: Semgrep reads rules and sources with the locale's encoding otherwise, which fails on Korean Windows
        Process p;
        try {
            p = Procs.stream(cmd, dir, Map.of("PYTHONUTF8", "1", "PYTHONIOENCODING", "utf-8", "SEMGREP_SEND_METRICS", "off", "CODEQL_EXTRACTOR_JAVASCRIPT_ALLOW_MINIFIED_FILES", "true"), r::log, r::log);
        } catch (java.io.IOException e) {
            String why = Procs.blocked(e.getMessage());
            throw why == null ? e : new IllegalStateException(why + " A SARIF report made on another computer can be imported instead.");
        }
        r.process = p;
        if (r.cancelled) Procs.kill(p);
        if (!p.waitFor(minutes, TimeUnit.MINUTES)) {
            Procs.kill(p);
            throw new IllegalStateException(r.engine + " did not finish within " + minutes + " minutes");
        }
        Thread.sleep(150);
        if (!r.cancelled && !fine.contains(p.exitValue())) {
            throw new IllegalStateException(r.engine + " exited with code " + p.exitValue() + (r.log.isEmpty() ? "" : ": " + String.join(" ", r.log.subList(Math.max(0, r.log.size() - 4), r.log.size()))));
        }
    }

    private List<JsonNode> semgrep(Run r, Path dir, Path src) throws Exception {
        Path out = dir.resolve("semgrep.sarif");
        List<String> cmd = new ArrayList<>(List.of(tools.semgrep().orElseThrow().toString(), "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--max-target-bytes=6000000", "--timeout=20",
                "--dataflow-traces", "--sarif", "--sarif-output=" + out));
        for (String c : settings.get().semgrepConfig.split("[,\\s]+")) if (!c.isBlank()) cmd.add("--config=" + c);
        cmd.add(src.toString());
        exec(r, cmd, dir, 20, Set.of(0, 1));
        return Files.isRegularFile(out) ? List.of(Json.tree(Files.readString(out, StandardCharsets.UTF_8))) : List.of();
    }

    private List<JsonNode> codeql(Run r, Path dir, Path src, List<CodeFile> files) throws Exception {
        Set<String> langs = new TreeSet<>();
        for (CodeFile f : files) if (CODEQL.containsKey(f.lang)) langs.add(CODEQL.get(f.lang));
        if (langs.isEmpty()) throw new IllegalArgumentException("CodeQL supports none of the collected languages");
        String bin = tools.codeql().orElseThrow().toString();
        List<JsonNode> out = new ArrayList<>();
        for (String lang : langs) {
            if (r.cancelled) break;
            Path db = dir.resolve("db-" + lang), sarif = dir.resolve(lang + ".sarif");
            exec(r, List.of(bin, "database", "create", db.toString(), "--language=" + lang, "--build-mode=none", "--source-root=" + src), dir, 30, Set.of(0));
            exec(r, List.of(bin, "database", "analyze", db.toString(), "codeql/" + lang + "-queries:codeql-suites/" + lang + "-security-extended.qls", "--download", "--format=sarif-latest", "--output=" + sarif), dir, 60, Set.of(0));
            if (Files.isRegularFile(sarif)) out.add(Json.tree(Files.readString(sarif, StandardCharsets.UTF_8)));
        }
        return out;
    }

    /** Imports a report made elsewhere; results are matched to collected files by their path. Returns how many matched. */
    public int importSarif(String text) {
        JsonNode s = Json.tryTree(text);
        if (s == null || !s.path("runs").isArray()) throw new IllegalArgumentException("Not a SARIF report");
        List<CodeFile> files = code.files(f -> true);
        Map<CodeFile, List<CodeHit>> hits = new HashMap<>();
        String name = s.path("runs").path(0).path("tool").path("driver").path("name").asText("import");
        parse(s, name, uri -> {
            String u = com.omniburp.net.RawRequest.decode(uri).replace('\\', '/').replaceFirst("^(file:/+|\\./)", "");
            CodeFile best = null;
            for (CodeFile f : files) {
                String n = f.name.replaceFirst(".* → ", "");
                if ((u.equals(n) || u.endsWith("/" + n) || n.endsWith("/" + u)) && (best == null || n.length() > best.name.length())) best = f;
            }
            return best;
        }, hits);
        code.sast(name, files, hits);
        return hits.values().stream().mapToInt(List::size).sum();
    }

    // ------------------------------------------------------------------ SARIF

    private static void parse(JsonNode sarif, String engine, java.util.function.Function<String, CodeFile> find, Map<CodeFile, List<CodeHit>> out) {
        int n = 0;
        Set<String> seen = new LinkedHashSet<>();
        for (JsonNode run : sarif.path("runs")) {
            Map<String, JsonNode> rules = new HashMap<>();
            run.path("tool").path("driver").path("rules").forEach(x -> rules.put(x.path("id").asText(), x));
            run.path("tool").path("extensions").forEach(ext -> ext.path("rules").forEach(x -> rules.put(x.path("id").asText(), x)));
            for (JsonNode res : run.path("results")) {
                if (n >= MAX_RESULTS) return;
                JsonNode loc = res.path("locations").path(0).path("physicalLocation");
                CodeFile f = find.apply(loc.path("artifactLocation").path("uri").asText());
                if (f == null) continue;
                String id = res.path("ruleId").asText(res.path("rule").path("id").asText());
                JsonNode rule = rules.getOrDefault(id, Json.obj());
                int line = Math.max(1, loc.path("region").path("startLine").asInt(1)), col = Math.max(1, loc.path("region").path("startColumn").asInt(1));
                if (!seen.add(id + "|" + f.id + "|" + line + "|" + col)) continue;
                n++;
                int[] at = region(f, loc.path("region"), line, col);
                String msg = res.path("message").path("text").asText(rule.path("shortDescription").path("text").asText()).replaceAll("\\s+", " ").trim();
                out.computeIfAbsent(f, k -> new ArrayList<>()).add(new CodeHit("sast", engine + ": " + title(id, rule), severity(res, rule), f.id, f.name, f.line(at[0]), f.column(at[0]), f.line(at[1]), f.column(at[1]),
                        Secrets.mask(Text.truncate(f.around(at[0], Math.min(at[1], at[0] + 160), 40, 100), 420)), f.match(at[0], at[1]), Text.truncate(msg, 500) + cwe(rule) + trace(res, find), null, List.of()));
            }
        }
    }

    /** Start and end of a result. Engines leave out the columns when they mean whole lines. */
    private static int[] region(CodeFile f, JsonNode r, int line, int col) {
        int last = r.path("endLine").asInt(line);
        if (!r.has("startColumn") && last == line || last < line || last > line + 12 || last > f.lines) return CodeView.range(f, line, col);
        int a = f.offset(line, col), b = r.has("endColumn") ? f.offset(last, r.path("endColumn").asInt()) : CodeView.range(f, last, 1)[1];
        return b > a ? new int[]{a, b} : CodeView.range(f, line, col);
    }

    private static String title(String id, JsonNode rule) {
        String s = rule.path("shortDescription").path("text").asText("");
        if (s.isEmpty() || s.startsWith("Semgrep Finding")) s = id.replaceAll(".*[./]", "").replace('-', ' ').replace('_', ' ');
        return Text.truncate(s, 140);
    }

    private static String severity(JsonNode res, JsonNode rule) {
        double score = rule.path("properties").path("security-severity").asDouble(-1);
        if (score >= 0) return score >= 7 ? "high" : score >= 4 ? "medium" : "low";
        return switch (res.path("level").asText(rule.path("defaultConfiguration").path("level").asText("warning"))) {
            case "error" -> "high";
            case "note", "none" -> "low";
            default -> "medium";
        };
    }

    private static final Pattern CWE = Pattern.compile("(?i)cwe[-/ ]?0*(\\d{1,4})");

    private static String cwe(JsonNode rule) {
        Set<String> s = new TreeSet<>();
        for (JsonNode t : rule.path("properties").path("tags")) {
            Matcher m = CWE.matcher(t.asText());
            if (m.find()) s.add("CWE-" + m.group(1));
        }
        return s.isEmpty() ? "" : " [" + String.join(", ", s) + "]";
    }

    /** Where the data comes from, when the engine traced it. */
    private static String trace(JsonNode res, java.util.function.Function<String, CodeFile> find) {
        JsonNode steps = res.path("codeFlows").path(0).path("threadFlows").path(0).path("locations");
        if (steps.size() < 2) return "";
        Map<String, Boolean> at = new LinkedHashMap<>();
        for (JsonNode s : steps) {
            JsonNode p = s.path("location").path("physicalLocation");
            CodeFile f = find.apply(p.path("artifactLocation").path("uri").asText());
            if (f != null) at.put(f.name.replaceAll(".*/", "") + ":" + p.path("region").path("startLine").asInt(), true);
        }
        List<String> l = new ArrayList<>(at.keySet());
        if (l.size() > 8) l = new ArrayList<>(java.util.stream.Stream.concat(l.subList(0, 4).stream(), java.util.stream.Stream.concat(java.util.stream.Stream.of("…"), l.subList(l.size() - 3, l.size()).stream())).toList());
        return " Data flow: " + String.join(" → ", l);
    }

    public ObjectNode view() {
        ObjectNode o = Json.obj();
        o.set("engines", Json.valueToTree(engines()));
        o.put("config", settings.get().semgrepConfig);
        if (last != null) o.set("run", Json.valueToTree(last));
        return o;
    }

}
