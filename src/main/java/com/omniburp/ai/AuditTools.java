package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.CodeBase;
import com.omniburp.code.CodeFile;
import com.omniburp.code.CodeHit;
import com.omniburp.code.CodeView;
import com.omniburp.code.RouteProbe;
import com.omniburp.code.Sast;
import com.omniburp.code.Secrets;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.fuzz.SmartPayloads;
import com.omniburp.model.Endpoint;
import com.omniburp.net.OobService;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.ScanCheck;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;

/** AI tools for reading the targets' code, following it to live routes, receiving callbacks and recommending tests. */
final class AuditTools {
    private static final int MAX_READ = 24_000;

    private final OmniBurpCore core;
    private final AiTools base;

    AuditTools(OmniBurpCore core, AiTools base) {
        this.core = core;
        this.base = base;
        Predicate<AiRun> code = r -> !core.code.files(visible(r)).isEmpty();
        // individually selected endpoints are a hard limit, so nothing outside them is requested
        Predicate<AiRun> discover = r -> r.sends() && r.endpointIds == null && !base.targets(r).isEmpty();
        Predicate<AiRun> callbacks = r -> r.sends() && core.oob.unavailable() == null;
        base.add("code_overview", "The code you may read: scripts seen in traffic, originals recovered from source maps, and the operator's source folder if allowed. Lists files with the number of leads by type.",
                "{\"query\":{\"type\":\"string\",\"description\":\"text in the file name\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\",\"description\":\"default 60, at most 200\"}}", code, this::overview);
        base.add("code_leads", "Leads that pattern matching and static analysis engines extracted from the code: route (API calls and server routes, with whether they were captured), sast, secret, sink, access, danger, message, comment, host. "
                        + "A lead is a place to read, not a finding.",
                "{\"type\":{\"type\":\"string\",\"description\":\"one type, or several separated by commas; default sast,sink,access,danger,secret\"},\"query\":{\"type\":\"string\"},\"unseen\":{\"type\":\"boolean\",\"description\":\"routes only: those never captured in traffic\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\",\"description\":\"default 50, at most 150\"}}",
                code, this::leads);
        base.add("search_code", "Search the code for text or a regular expression (case-insensitive).",
                "{\"query\":{\"type\":\"string\"},\"regex\":{\"type\":\"boolean\"},\"file_id\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\",\"description\":\"default 40, at most 100\"}}", code, this::search, "query");
        base.add("read_code", "Read part of a file with line numbers. Minified files have very long lines: give the column from a lead or search result.",
                "{\"file_id\":{\"type\":\"string\"},\"line\":{\"type\":\"integer\"},\"column\":{\"type\":\"integer\"},\"lines\":{\"type\":\"integer\",\"description\":\"default 120, at most 600\"}}", code, this::read, "file_id");
        base.add("run_sast", "Run an installed static analysis engine over the code; its results then appear in code_leads as type sast. Can take minutes; call again to wait for it.",
                "{\"engine\":{\"type\":\"string\",\"enum\":[\"semgrep\",\"codeql\"]}}", r -> r.sends() && r.allowExternal && code.test(r) && !core.sast.engines().isEmpty() && (r.allowSource || core.code.folder() == null), this::sast);
        base.add("fetch_code", "Download scripts and source maps that the captured code refers to but that were never captured. Each one costs a request.",
                "{\"limit\":{\"type\":\"integer\",\"description\":\"default 20, at most 60\"}}", r -> discover.test(r) && code.test(r), this::fetch);
        base.add("probe_route", "Request a route that you found in code on the target, with the captured session. If it exists it becomes a normal endpoint with an id that the other tools accept. "
                        + "{placeholders} are filled with values from traffic. Start with GET unless the code shows another method.",
                "{\"path\":{\"type\":\"string\",\"description\":\"path and query\"},\"method\":{\"type\":\"string\"},\"body\":{\"type\":\"string\"},\"content_type\":{\"type\":\"string\"},\"origin\":{\"type\":\"string\",\"description\":\"which target, when there are several\"}}",
                discover, this::probe, "path");
        base.add("oob_payload", "Get a unique host name that reports every DNS lookup and HTTP request it receives (Burp Collaborator). Use it to prove blind SSRF, command injection, XXE and similar; use each one in a single request.",
                "{\"note\":{\"type\":\"string\",\"description\":\"where you will use it\"}}", callbacks, this::oobPayload, "note");
        base.add("oob_poll", "See which of your callback hosts were contacted.",
                "{\"wait_seconds\":{\"type\":\"integer\",\"description\":\"default 10, at most 60\"}}", callbacks, this::oobPoll);
        base.add("suggest_test", "Recommend a test to the operator, who can start it with one click. Use it for promising ideas you do not carry out yourself. Be specific to this endpoint: name the parameter, why it is suspicious, "
                        + "what to send and what answer would prove it.",
                "{\"endpoint_id\":{\"type\":\"string\"},\"title\":{\"type\":\"string\"},\"vuln_class\":{\"type\":\"string\",\"description\":\"e.g. IDOR, SQL injection, race condition\"},\"priority\":{\"type\":\"string\",\"enum\":[\"high\",\"medium\",\"low\"]},"
                        + "\"why\":{\"type\":\"string\",\"description\":\"what in the traffic or code points to it\"},\"tactic\":{\"type\":\"string\",\"description\":\"steps to take, in order\"},\"expected\":{\"type\":\"string\",\"description\":\"the response that would prove it, and what would rule it out\"},"
                        + "\"impact\":{\"type\":\"string\",\"description\":\"what an attacker gains\"},\"checks\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"check ids from list_checks\"},"
                        + "\"sets\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"smart fuzz sets: " + String.join(", ", SmartPayloads.SETS.keySet()) + "\"},"
                        + "\"payloads\":{\"type\":\"object\",\"description\":\"{insertionPointKey: [raw values]}\",\"additionalProperties\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}},"
                        + "\"code_ref\":{\"type\":\"string\",\"description\":\"file_id:line, when code supports it\"}}",
                r -> true, this::suggest, "endpoint_id", "title", "priority", "why", "tactic", "expected");
    }

    /** Files of the run's targets; the operator's own source folder only when allowed. */
    Predicate<CodeFile> visible(AiRun run) {
        Set<String> origins = new TreeSet<>();
        for (Endpoint e : base.targets(run)) origins.add(e.origin);
        return f -> f.source == CodeFile.Source.FOLDER ? run.allowSource : origins.contains(f.origin) && !Boolean.FALSE.equals(f.inScope);
    }

    private CodeFile file(AiRun run, String id) {
        CodeFile f = core.code.file(id);
        if (f == null || !visible(run).test(f)) throw new IllegalArgumentException("Unknown file " + id + "; use an id from code_overview, code_leads or search_code");
        return f;
    }

    private static int bound(JsonNode args, String key, int def, int min, int max) {
        return Math.max(min, Math.min(max, args.path(key).asInt(def)));
    }

    // ------------------------------------------------------------------ code

    private JsonNode overview(AiRun run, JsonNode args) {
        String q = args.path("query").asText("").toLowerCase(Locale.ROOT);
        List<CodeFile> l = new ArrayList<>(core.code.files(visible(run)).stream().filter(f -> f.name.toLowerCase(Locale.ROOT).contains(q)).toList());
        l.sort(java.util.Comparator.comparing((CodeFile f) -> f.library).thenComparing(f -> -f.counts().values().stream().mapToInt(Integer::intValue).sum()));
        int off = bound(args, "offset", 0, 0, Integer.MAX_VALUE), lim = bound(args, "limit", 60, 1, 200);
        ObjectNode o = Json.obj().put("total", l.size()).put("still_loading", core.code.busy());
        ArrayNode a = o.putArray("files");
        for (CodeFile f : l.subList(Math.min(off, l.size()), Math.min(l.size(), off + lim))) {
            ObjectNode n = a.addObject().put("id", f.id).put("name", f.name).put("lang", f.lang).put("lines", f.lines).put("size", f.size)
                    .put("from", switch (f.source) {
                        case TRAFFIC -> "traffic";
                        case MAP -> "source map";
                        case FOLDER -> "operator's source folder";
                    });
            if (f.library) n.put("library", true);
            n.set("leads", Json.valueToTree(f.counts()));
        }
        if (off + lim < l.size()) o.put("next_offset", off + lim);
        int missing = core.code.missing(visible(run)).size();
        if (missing > 0) o.put("referenced_but_not_captured", missing);
        o.set("static_analysis_engines", Json.valueToTree(core.sast.engines()));
        return o;
    }

    private JsonNode leads(AiRun run, JsonNode args) {
        String type = args.path("type").asText("").replaceAll("\\s", ""), q = args.path("query").asText("");
        if (type.isEmpty()) type = "sast,sink,access,danger,secret";
        int off = bound(args, "offset", 0, 0, Integer.MAX_VALUE), lim = bound(args, "limit", 50, 1, 150);
        ObjectNode o = Json.obj();
        int total;
        if (type.equals("route")) {
            boolean unseen = args.path("unseen").asBoolean(false);
            List<CodeBase.Route> l = core.code.routes(visible(run)).stream().filter(r -> !(unseen && r.seen) && (r.path + r.method).toLowerCase(Locale.ROOT).contains(q.toLowerCase(Locale.ROOT))).toList();
            total = l.size();
            ArrayNode a = o.putArray("routes");
            for (CodeBase.Route r : l.subList(Math.min(off, total), Math.min(total, off + lim))) {
                ObjectNode n = a.addObject().put("method", r.method).put("path", r.path).put("captured", r.seen);
                if (r.endpointId != null) n.put("endpoint_id", r.endpointId);
                if (!r.params.isEmpty()) n.set("params", Json.valueToTree(r.params.stream().limit(30).toList()));
                ArrayNode at = n.putArray("at");
                r.at.stream().limit(3).forEach(h -> at.add(h.fileId() + ":" + h.line() + ":" + h.column() + " " + h.file()));
            }
        } else {
            List<CodeHit> l = core.code.hits(visible(run), type, q);
            total = l.size();
            ArrayNode a = o.putArray("leads");
            for (CodeHit h : l.subList(Math.min(off, total), Math.min(total, off + lim))) {
                JsonNode m = CodeBase.masked(h);
                a.addObject().put("type", h.type()).put("title", h.title()).put("severity", h.severity()).put("file_id", h.fileId()).put("file", h.file()).put("line", h.line()).put("column", h.column())
                        .put("value", Text.truncate(m.path("value").asText(), 600)).put("code", Text.truncate(h.snippet(), 300));
            }
        }
        o.put("total", total);
        if (off + lim < total) o.put("next_offset", off + lim);
        return o;
    }

    private JsonNode search(AiRun run, JsonNode args) {
        Predicate<CodeFile> see = visible(run);
        if (args.path("file_id").isTextual()) {
            CodeFile only = file(run, args.path("file_id").asText());
            see = f -> f == only;
        }
        ArrayNode a = core.code.search(see, args.path("query").asText(), args.path("regex").asBoolean(false), bound(args, "limit", 40, 1, 100));
        ObjectNode o = Json.obj().put("shown", a.size());
        o.set("matches", a);
        return o;
    }

    private JsonNode read(AiRun run, JsonNode args) {
        CodeFile f = file(run, args.path("file_id").asText());
        String s = f.read(args.path("line").asInt(1), args.path("column").asInt(1), bound(args, "lines", 120, 1, 600), MAX_READ);
        if (run.redact) s = run.redactor.text(Text.nz(f.origin), Secrets.mask(s));
        return Json.obj().put("file", f.name).put("total_lines", f.lines).put("code", s);
    }

    private JsonNode sast(AiRun run, JsonNode args) throws Exception {
        Sast.Run r = core.sast.last();
        if (r == null || !r.status.equals("running")) r = core.sast.start(args.path("engine").asText(""));
        long end = System.nanoTime() + AiTools.maxWaitMs * 1_000_000;
        while (r.status.equals("running") && !run.cancelled && System.nanoTime() < end) Thread.sleep(150);
        ObjectNode o = Json.obj().put("engine", r.engine).put("status", r.status).put("files", r.files).put("results", r.results);
        if (r.error != null) o.put("error", r.error);
        return o;
    }

    /** What the operator sees next to a finding or recommendation that rests on code. */
    ObjectNode excerpt(AiRun run, String ref, String title, String severity) {
        String[] p = ref.trim().split(":");
        if (p.length < 2 || !p[1].matches("\\d{1,8}")) throw new IllegalArgumentException("code_ref must be file_id:line");
        CodeFile f = file(run, p[0]);
        int line = Integer.parseInt(p[1]), col = p.length > 2 && p[2].matches("\\d{1,8}") ? Integer.parseInt(p[2]) : 1;
        if (line < 1 || line > f.lines) throw new IllegalArgumentException("code_ref: " + f.name + " has only " + f.lines + " lines");
        int[] at = CodeView.range(f, line, col);
        ObjectNode o = Json.obj().put("code_file", f.name).put("code_line", line).put("code_ref", f.id + ":" + line + (col > 1 ? ":" + col : ""));
        o.set("code_view", CodeView.snapshot(f, at[0], at[1], title, severity));
        return o.put("code", Secrets.mask(f.read(Math.max(1, line - (col > 1 ? 0 : 3)), Math.max(1, col - 200), 9, 1600)));
    }

    // ------------------------------------------------------------------ from code to live routes

    private JsonNode fetch(AiRun run, JsonNode args) {
        int max = Math.min(base.remaining(run), bound(args, "limit", 20, 1, 60));
        List<String> urls = core.code.missing(visible(run));
        int before = core.code.files(visible(run)).size();
        int[] sent = {0};
        int ok = core.probe.fetch(urls, core.code, max, url -> {
            if (run.cancelled || Boolean.FALSE.equals(core.scopeCheck.apply(url))) return false;
            run.direct.incrementAndGet();
            sent[0]++;
            return true;
        });
        for (int i = 0; i < 100 && core.code.busy(); i++) sleep(100);
        return Json.obj().put("requested", sent[0]).put("received", ok).put("still_missing", Math.max(0, urls.size() - ok)).put("new_files", core.code.files(visible(run)).size() - before);
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private JsonNode probe(AiRun run, JsonNode args) throws Exception {
        base.remaining(run);
        Set<String> origins = new TreeSet<>();
        for (Endpoint e : base.targets(run)) origins.add(e.origin);
        String origin = args.path("origin").asText("").replaceAll("/+$", "");
        if (origin.isEmpty()) {
            if (origins.size() > 1) throw new IllegalArgumentException("Several targets; name the origin, one of " + origins);
            origin = origins.iterator().next();
        }
        if (!origins.contains(origin)) throw new IllegalArgumentException(origin + " is not one of this run's targets: " + origins);
        String o = origin, method = args.path("method").asText("GET").trim().toUpperCase(Locale.ROOT);
        if (!method.matches("GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE")) throw new IllegalArgumentException("Invalid method");
        String path = core.probe.fill(o, run.redactor.reveal(o, args.path("path").asText().trim()));
        if (!path.startsWith("/") || path.startsWith("//") || path.matches("(?s).*[\\s\\x00-\\x1f#].*")) throw new IllegalArgumentException("path must start with / and contain no spaces");
        AiTools.refuseDestructive(run, method, RawRequest.decode(path), null);
        if (Boolean.FALSE.equals(core.scopeCheck.apply(o + path))) throw new IllegalArgumentException("That URL is outside the target scope");
        Endpoint donor = core.probe.donor(o);
        if (donor == null) throw new IllegalArgumentException("Nothing captured on " + o + " can serve as a template");
        String type = args.path("content_type").asText(null);
        if (type != null && type.matches("(?s).*[\\r\\n].*")) throw new IllegalArgumentException("Invalid content type");
        RouteProbe.Result r = core.probe.probe(donor, method, path, type, run.redactor.reveal(o, args.path("body").asText("")));
        run.direct.addAndGet(r.requests());
        String ref = "req-" + run.direct.get();
        run.exchanges.put(ref, new AiRun.Sent(r.endpointId(), r.request(), r.response()));
        ObjectNode out = Json.obj().put("verdict", r.verdict()).put("ref", ref).put("status", r.response().status).put("request", Text.truncate(run.redactor.message(o, r.request()), 2000))
                .put("response", Text.truncate(run.redactor.message(o, r.response().toRaw()), 5000));
        if (r.endpointId() != null) out.put("endpoint_id", r.endpointId());
        return out;
    }

    // ------------------------------------------------------------------ callbacks

    private JsonNode oobPayload(AiRun run, JsonNode args) {
        if (run.callbacks.size() >= 200) throw new IllegalStateException("At most 200 callback hosts per run");
        String note = Text.truncate(args.path("note").asText(), 200);
        String host = core.oob.host(i -> run.event("info", (run.lang.equals("ko") ? "외부 콜백 수신: " : "Callback received: ") + i.type() + " · " + i.from() + " · " + note));
        run.callbacks.put(host, note);
        return Json.obj().put("host", host).put("url", "http://" + host + "/");
    }

    private JsonNode oobPoll(AiRun run, JsonNode args) {
        long end = System.nanoTime() + bound(args, "wait_seconds", 10, 0, 60) * 1_000_000_000L;
        ArrayNode a = Json.arr();
        while (true) {
            core.oob.poll();
            a.removeAll();
            for (var e : List.copyOf(run.callbacks.entrySet())) {
                for (OobService.Interaction i : core.oob.interactions(e.getKey())) {
                    a.addObject().put("host", i.host()).put("note", e.getValue()).put("type", i.type()).put("from", i.from()).put("detail", run.redactor.text(i.host(), Text.truncate(i.detail(), 800)));
                }
            }
            if (!a.isEmpty() || run.cancelled || System.nanoTime() >= end) break;
            sleep(1000);
        }
        ObjectNode o = Json.obj().put("hosts_waiting", run.callbacks.size());
        o.set("interactions", a);
        return o;
    }

    // ------------------------------------------------------------------ recommendations

    private JsonNode suggest(AiRun run, JsonNode args) {
        Endpoint e = base.endpoint(run, args.path("endpoint_id").asText());
        Suggestion s = new Suggestion();
        s.runId = run.id;
        s.model = run.model;
        s.endpointId = e.id;
        s.title = Text.truncate(args.path("title").asText().trim(), 200);
        if (s.title.isEmpty()) throw new IllegalArgumentException("title is required");
        s.vulnClass = Text.truncate(args.path("vuln_class").asText(""), 80);
        s.priority = args.path("priority").asText("medium");
        if (!Set.of("high", "medium", "low").contains(s.priority)) throw new IllegalArgumentException("priority must be high, medium or low");
        s.why = Text.truncate(args.path("why").asText(), 3000);
        s.tactic = Text.truncate(args.path("tactic").asText(), 5000);
        s.expected = Text.truncate(args.path("expected").asText(), 2000);
        s.impact = Text.truncate(args.path("impact").asText(""), 2000);
        for (String id : AiTools.strings(args.path("checks"))) {
            ScanCheck c = core.scans.check(id);
            if (c == null) throw new IllegalArgumentException("Unknown check " + id + "; see list_checks");
            s.checks.add(id);
        }
        for (String id : AiTools.strings(args.path("sets"))) {
            if (!SmartPayloads.SETS.containsKey(id)) throw new IllegalArgumentException("Unknown set " + id + "; sets are " + SmartPayloads.SETS.keySet());
            s.sets.add(id);
        }
        Map<String, InsertionPoint> known = new LinkedHashMap<>();
        for (InsertionPoint p : InsertionPoints.compute(e)) known.put(p.key, p);
        var it = args.path("payloads").fields();
        while (it.hasNext()) {
            var f = it.next();
            if (!known.containsKey(f.getKey())) throw new IllegalArgumentException("Unknown insertion point " + f.getKey() + "; this endpoint has " + known.keySet());
            Set<String> vs = new LinkedHashSet<>();
            for (String v : AiTools.strings(f.getValue())) if (vs.size() < 60) vs.add(run.redactor.reveal(e.origin, Text.truncate(v, 4000)));
            if (!vs.isEmpty() && s.payloads.size() < 12) s.payloads.put(f.getKey(), List.copyOf(vs));
        }
        if (args.path("code_ref").isTextual() && !args.path("code_ref").asText().isBlank()) s.code = excerpt(run, args.path("code_ref").asText(), s.title, s.priority);
        run.suggest(s);
        return Json.obj().put("id", s.id).put("ok", true);
    }
}
