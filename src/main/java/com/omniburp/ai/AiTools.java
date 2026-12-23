package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.AuthDetector;
import com.omniburp.decode.MagicDecoder;
import com.omniburp.fuzz.FuzzAnalyzer;
import com.omniburp.fuzz.FuzzJob;
import com.omniburp.fuzz.FuzzRequest;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.fuzz.SmartPayloads;
import com.omniburp.idor.IdorEngine;
import com.omniburp.idor.IdorSession;
import com.omniburp.jwt.Jwt;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.scan.ScanJob;
import com.omniburp.scan.checks.Fingerprint;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The tools an AI run may use. Every limit is enforced here, not in the prompt: targets, request budget, destructive requests,
 * external programs, and which options a model may set.
 */
final class AiTools {
    /** Tool calls return after this long at the latest; a job that is still running is polled with get_job. */
    static long maxWaitMs = 100_000;
    private static final int MAX_CUSTOM_PAYLOADS = 400;
    private static final Pattern DESTRUCTIVE = Pattern.compile(
            "(?i:(?<![a-z])(delete|remove|destroy|drop|purge|wipe|erase|truncate|deactivate|terminate|shutdown|logout|signout|sign[-_]out|log[-_]out)(?![a-z]))"
                    + "|(?<![A-Za-z])(delete|remove|destroy|drop|purge|wipe|erase|deactivate|terminate)(?=[A-Z])|(?<=[a-z])(Delete|Remove|Destroy|Purge|Wipe|Erase)(?![a-z])");
    private static final Pattern MUTATION_FIELD = Pattern.compile("mutation[^{]*\\{\\s*(?:\\w+\\s*:\\s*)?(\\w+)");
    /** Options that widen what a tool does to the target beyond detection. */
    private static final Set<String> RISKY_OPTIONS = Set.of("onlyUrldns");

    private interface Tool {
        JsonNode call(AiRun run, JsonNode args) throws Exception;
    }

    private record Spec(String description, String schema, Tool tool) {}

    private final OmniBurpCore core;
    private final Map<String, Spec> tools = new LinkedHashMap<>();

    AiTools(OmniBurpCore core) {
        this.core = core;
        add("set_plan", "Publish or update your test plan for the operator. Call it first, and again whenever a step changes.",
                "{\"steps\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"status\":{\"type\":\"string\",\"enum\":[\"pending\",\"in_progress\",\"done\",\"skipped\"]}},\"required\":[\"title\",\"status\"]}}}",
                this::setPlan, "steps");
        add("list_endpoints", "List the endpoints you may test, with parameters, authentication, flags and observed statuses. Several operations can share one URL (GraphQL, SOAP, postbacks, WebSocket messages).",
                "{\"kind\":{\"type\":\"string\",\"description\":\"api, graphql, soap, websocket, stream, page, static or preflight\"},\"query\":{\"type\":\"string\",\"description\":\"text in method, host, path or operation\"},\"flag\":{\"type\":\"string\"},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\",\"description\":\"default 60, at most 150\"}}",
                this::listEndpoints);
        add("get_endpoint", "Everything known about one endpoint: insertion points with recommended payload sets, the latest captured request and response, token details and detected technologies.",
                "{\"endpoint_id\":{\"type\":\"string\"}}", this::getEndpoint, "endpoint_id");
        add("list_checks", "List scanner checks and external tools, whether they can run, how many of the given endpoints they apply to, and the options you may set.",
                "{\"endpoint_ids\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}", this::listChecks);
        add("run_checks", "Run scanner checks on endpoints. Checks are precise and cheap; choose only those that fit what you know about each endpoint. Returns findings, or a job id if still running.",
                "{\"endpoint_ids\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"checks\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"options\":{\"type\":\"object\",\"description\":\"{checkId: {option: value}}\"},\"wait_seconds\":{\"type\":\"integer\"}}",
                this::runChecks, "endpoint_ids", "checks");
        add("smart_fuzz", "Fuzz insertion points of one endpoint and get the responses that stand out from the original one, scored with named signals. "
                        + "Without 'sets' or 'payloads' the sets are picked per point. Give your own 'payloads' (raw values; they are encoded for their position) to follow up on something specific. Sets: "
                        + String.join(", ", SmartPayloads.SETS.keySet()) + ".",
                "{\"endpoint_id\":{\"type\":\"string\"},\"points\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"insertion point keys; default: path ids, query and body\"},\"sets\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"payloads\":{\"type\":\"object\",\"description\":\"{pointKey: [values]}\",\"additionalProperties\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}},\"wait_seconds\":{\"type\":\"integer\"}}",
                this::smartFuzz, "endpoint_id");
        add("get_fuzz_result", "Full request and response of one fuzz result.",
                "{\"job_id\":{\"type\":\"string\"},\"index\":{\"type\":\"integer\"}}", this::fuzzResult, "job_id", "index");
        add("get_job", "Wait for a job you started and get its results.",
                "{\"job_id\":{\"type\":\"string\"},\"wait_seconds\":{\"type\":\"integer\"}}", this::getJob, "job_id");
        add("stop_job", "Stop a job you started.", "{\"job_id\":{\"type\":\"string\"}}", this::stopJob, "job_id");
        add("send_request", "Send one request based on an endpoint's captured request, to verify a hypothesis or a finding. Credentials are filled in for you. "
                        + "The host cannot be changed. For WebSocket endpoints the body is the message to send.",
                "{\"endpoint_id\":{\"type\":\"string\"},\"set\":{\"type\":\"object\",\"description\":\"{insertionPointKey: raw value}, encoded for its position\",\"additionalProperties\":{\"type\":\"string\"}},"
                        + "\"method\":{\"type\":\"string\"},\"target\":{\"type\":\"string\",\"description\":\"path and query on the same host\"},\"headers\":{\"type\":\"object\",\"description\":\"{name: value}; an empty value removes the header\",\"additionalProperties\":{\"type\":\"string\"}},"
                        + "\"body\":{\"type\":\"string\"},\"session\":{\"type\":\"string\",\"description\":\"'anonymous' to drop all credentials, or the id of a configured session from list_sessions\"}}",
                this::sendRequest, "endpoint_id");
        add("list_sessions", "List the identities the operator configured for access-control tests.", "{}", this::listSessions);
        add("decode", "Decode a value (URL, Base64, hex, gzip, JWT, serialized objects …), nested encodings included.",
                "{\"value\":{\"type\":\"string\"}}", this::decode, "value");
        add("report_finding", "Report a vulnerability you confirmed. evidence_ref must point to the exchange that proves it: a ref returned by send_request, run_checks or smart_fuzz.",
                "{\"title\":{\"type\":\"string\"},\"severity\":{\"type\":\"string\",\"enum\":[\"critical\",\"high\",\"medium\",\"low\",\"info\"]},\"confidence\":{\"type\":\"string\",\"enum\":[\"certain\",\"firm\",\"tentative\"]},"
                        + "\"endpoint_id\":{\"type\":\"string\"},\"location\":{\"type\":\"string\",\"description\":\"insertion point\"},\"payload\":{\"type\":\"string\"},\"evidence\":{\"type\":\"string\",\"description\":\"the response excerpt that proves it\"},"
                        + "\"detail\":{\"type\":\"string\",\"description\":\"what is wrong, impact, how to reproduce\"},\"remediation\":{\"type\":\"string\"},\"evidence_ref\":{\"type\":\"string\"}}",
                this::report, "title", "severity", "endpoint_id", "evidence", "detail", "evidence_ref");
    }

    private void add(String name, String description, String props, Tool t, String... required) {
        ObjectNode schema = Json.obj().put("type", "object");
        schema.set("properties", Json.tree(props));
        schema.set("required", Json.valueToTree(required));
        schema.put("additionalProperties", false);
        tools.put(name, new Spec(description, Json.write(schema), t));
    }

    ArrayNode describe() {
        ArrayNode a = Json.arr();
        tools.forEach((n, s) -> a.addObject().put("name", n).put("description", s.description).set("inputSchema", Json.tree(s.schema)));
        return a;
    }

    /** Runs a tool, recording it on the run's timeline. */
    String call(AiRun run, String name, JsonNode args) throws Exception {
        Spec s = tools.get(name);
        if (s == null) throw new IllegalArgumentException("Unknown tool: " + name);
        if (run.cancelled) throw new IllegalStateException("The run was stopped by the operator or a limit. Finish with your final answer.");
        run.toolCalls.incrementAndGet();
        AiRun.Event ev = null;
        if (!name.equals("set_plan")) {
            ev = run.event("tool", null);
            ev.tool = name;
            ev.args = args;
            ev.status = "running";
        }
        long t0 = System.nanoTime();
        try {
            JsonNode out = s.tool.call(run, args == null ? Json.obj() : args);
            if (ev != null) {
                ev.status = "done";
                ev.text = summarise(name, out);
                if (out.path("job_id").isTextual()) ev.job = out.path("job_id").asText();
            }
            return Json.write(out);
        } catch (Exception e) {
            if (ev != null) {
                ev.status = "failed";
                ev.text = e.getMessage();
            }
            throw e;
        } finally {
            if (ev != null) {
                ev.ms = (System.nanoTime() - t0) / 1_000_000;
                run.touch(ev);
            }
        }
    }

    private static String summarise(String name, JsonNode o) {
        return switch (name) {
            case "list_endpoints" -> o.path("total").asInt() + " endpoint(s)";
            case "run_checks", "smart_fuzz", "get_job", "stop_job" -> o.path("job_id").asText() + " · " + o.path("status").asText()
                    + (o.has("findings") ? " · " + o.path("findings").size() + " finding(s)" : o.has("interesting") ? " · " + o.path("interesting").asInt() + " interesting" : "");
            case "send_request" -> "HTTP " + o.path("status").asInt() + " · " + o.path("length").asInt() + " B · " + o.path("ms").asLong() + " ms";
            case "report_finding" -> o.path("id").asText();
            default -> "";
        };
    }

    // ------------------------------------------------------------------ limits

    private boolean allowed(AiRun run, Endpoint e) {
        if (run.endpointIds != null) return run.endpointIds.contains(e.id);
        return Boolean.TRUE.equals(e.inScope) && !Boolean.FALSE.equals(core.scopeCheck.apply(e.origin + e.path.replaceAll("[{}]", "")));
    }

    /** Endpoints this run may touch. */
    List<Endpoint> targets(AiRun run) {
        return core.repo.endpoints().stream().filter(e -> allowed(run, e)).toList();
    }

    private Endpoint endpoint(AiRun run, JsonNode args) {
        return endpoint(run, args.path("endpoint_id").asText());
    }

    private Endpoint endpoint(AiRun run, String id) {
        Endpoint e = core.repo.get(id);
        if (e == null || !allowed(run, e)) throw new IllegalArgumentException("Endpoint " + id + " is not one of this run's targets; use an id from list_endpoints");
        if (e.latest() == null) throw new IllegalArgumentException("Endpoint " + id + " has no captured request");
        return e;
    }

    static boolean destructive(String method, String path, String operation) {
        return "DELETE".equalsIgnoreCase(method) || DESTRUCTIVE.matcher(path == null ? "" : path).find() || (operation != null && DESTRUCTIVE.matcher(operation).find());
    }

    private static void refuseDestructive(AiRun run, String method, String path, String operation) {
        if (!run.allowDestructive && destructive(method, path, operation)) {
            throw new IllegalArgumentException("Refused: " + method + " " + path + (operation == null ? "" : " (" + operation + ")")
                    + " looks destructive and the operator did not allow destructive requests. Do not work around this; mention it in your summary if it matters.");
        }
    }

    int used(AiRun run) {
        int n = run.direct.get();
        for (String id : List.copyOf(run.jobs)) {
            ScanJob s = core.scans.get(id);
            if (s != null) n += s.requests.get();
            FuzzJob f = core.fuzz.get(id);
            if (f != null) n += (int) f.sent;
        }
        return n;
    }

    private int remaining(AiRun run) {
        int left = run.maxRequests - used(run);
        if (left <= 0) throw new IllegalStateException("The request budget (" + run.maxRequests + ") is used up. Report what you confirmed and finish.");
        return left;
    }

    /** Stops every job of a run. */
    void stopJobs(AiRun run) {
        for (String id : List.copyOf(run.jobs)) {
            core.scans.cancel(id);
            core.fuzz.cancel(id);
        }
    }

    private static long waitMs(JsonNode args) {
        return args.has("wait_seconds") ? Math.max(0, Math.min(maxWaitMs, args.path("wait_seconds").asLong() * 1000)) : maxWaitMs;
    }

    private static void await(AiRun run, BooleanSupplier done, long ms) throws InterruptedException {
        long end = System.nanoTime() + ms * 1_000_000;
        while (!done.getAsBoolean() && !run.cancelled && System.nanoTime() < end) Thread.sleep(100);
    }

    private static Set<String> strings(JsonNode a) {
        Set<String> out = new LinkedHashSet<>();
        if (a.isTextual()) out.add(a.asText());
        a.forEach(n -> out.add(n.asText()));
        return out;
    }

    // ------------------------------------------------------------------ knowledge

    private JsonNode setPlan(AiRun run, JsonNode args) {
        ArrayNode steps = Json.arr();
        for (JsonNode s : args.path("steps")) {
            if (steps.size() >= 40) break;
            steps.addObject().put("title", Text.truncate(s.path("title").asText(), 300)).put("status", s.path("status").asText("pending"));
        }
        run.plan(steps);
        return Json.obj().put("ok", true);
    }

    private JsonNode listEndpoints(AiRun run, JsonNode args) {
        String kind = args.path("kind").asText(""), flag = args.path("flag").asText(""), q = args.path("query").asText("").toLowerCase(Locale.ROOT);
        List<Endpoint> all = targets(run);
        List<Endpoint> l = all.stream().filter(e -> (kind.isEmpty() ? !e.kind.equals("static") && !e.kind.equals("preflight") : e.kind.equals(kind))
                && (flag.isEmpty() || e.flags.contains(flag))
                && (q.isEmpty() || (e.method + " " + e.origin + e.display()).toLowerCase(Locale.ROOT).contains(q))).toList();
        int off = Math.max(0, args.path("offset").asInt(0)), lim = Math.max(1, Math.min(150, args.path("limit").asInt(60)));
        ObjectNode o = Json.obj().put("total", l.size());
        Map<String, Integer> kinds = new java.util.TreeMap<>();
        all.forEach(e -> kinds.merge(e.kind, 1, Integer::sum));
        o.set("kinds", Json.valueToTree(kinds));
        ArrayNode a = o.putArray("endpoints");
        for (Endpoint e : l.subList(Math.min(off, l.size()), Math.min(l.size(), off + lim))) {
            ObjectNode n = a.addObject().put("id", e.id).put("request", e.method + " " + e.origin + e.path);
            if (e.operation != null) n.put("operation", e.operation);
            n.put("kind", e.kind);
            n.set("flags", Json.valueToTree(e.flags));
            n.set("auth", Json.valueToTree(e.authTypes));
            n.set("params", Json.valueToTree(e.params.values().stream().filter(p -> p.location != ParamLocation.HEADER)
                    .map(p -> p.location.name().toLowerCase(Locale.ROOT) + ":" + p.name).limit(25).toList()));
            n.set("statuses", Json.valueToTree(e.responses.keySet()));
            if (!run.allowDestructive && destructive(e.method, e.path, e.operation)) n.put("blocked", "destructive");
        }
        if (off + lim < l.size()) o.put("next_offset", off + lim);
        return o;
    }

    private JsonNode getEndpoint(AiRun run, JsonNode args) {
        Endpoint e = endpoint(run, args);
        Endpoint.Sample s = e.latest();
        String h = e.origin;
        ObjectNode o = Json.obj().put("id", e.id).put("kind", e.kind);
        if (e.operation != null) o.put("operation", e.operation);
        o.set("flags", Json.valueToTree(e.flags));
        o.put("times_seen_authenticated", e.authHits).put("times_seen_anonymous", e.anonHits).put("sessions_seen", e.sessionTags.size());
        // learn the credentials first, so that they are masked everywhere below
        String req = run.redactor.message(h, s.request), resp = run.redactor.message(h, s.response);
        ArrayNode pts = o.putArray("insertion_points");
        for (InsertionPoint p : InsertionPoints.compute(e)) {
            ObjectNode n = pts.addObject().put("key", p.key).put("value", Text.truncate(p.location == ParamLocation.COOKIE
                    ? run.redactor.cookieValue(h, p.name, p.original) : run.redactor.value(h, p.name, p.original), 300));
            n.set("suggested_sets", Json.valueToTree(SmartPayloads.choose(p)));
        }
        Set<String> tokens = new LinkedHashSet<>();
        Matcher m = Jwt.TOKEN.matcher(s.request + "\n" + s.response);
        while (m.find() && tokens.size() < 4) tokens.add(m.group());
        if (!tokens.isEmpty()) {
            ArrayNode a = o.putArray("json_web_tokens");
            for (String t : tokens) {
                try {
                    ObjectNode v = Jwt.view(t);
                    ObjectNode n = a.addObject();
                    n.set("header", v.path("header"));
                    List<String> claims = new ArrayList<>();
                    v.path("payload").fieldNames().forEachRemaining(claims::add);
                    n.set("claims", Json.valueToTree(claims));
                    n.set("warnings", v.path("warnings"));
                } catch (RuntimeException ignored) {
                    // not a token after all
                }
            }
        }
        Map<String, String> techs = new LinkedHashMap<>();
        Fingerprint.analyse(s.request, s.response, techs);
        if (!techs.isEmpty()) o.set("technologies", Json.valueToTree(techs));
        o.put("request", Text.truncate(req, 8000)).put("response", Text.truncate(resp, 6000));
        return o;
    }

    private JsonNode listSessions(AiRun run, JsonNode args) {
        ObjectNode o = Json.obj();
        ArrayNode a = o.putArray("sessions");
        for (IdorSession s : core.idor.sessions()) a.addObject().put("id", s.anonymous ? "anonymous" : s.id).put("name", s.name).put("privilege", s.privilege);
        return o;
    }

    private JsonNode decode(AiRun run, JsonNode args) {
        String v = args.path("value").asText();
        if (v.contains("<secret-")) throw new IllegalArgumentException("Masked credentials cannot be decoded; get_endpoint describes the tokens");
        ObjectNode o = MagicDecoder.decode(v).toJson();
        o.remove(List.of("input", "steps"));
        return Json.tree(run.redactor.text("decoded", Json.write(o)));
    }

    // ------------------------------------------------------------------ scanner

    private JsonNode listChecks(AiRun run, JsonNode args) {
        List<Endpoint> eps = args.path("endpoint_ids").isEmpty() ? targets(run) : strings(args.path("endpoint_ids")).stream().map(id -> endpoint(run, id)).toList();
        ObjectNode applies = core.scans.applicability(eps.stream().map(e -> e.id).toList());
        ArrayNode a = Json.arr();
        for (ScanCheck c : core.scans.checks()) {
            ObjectNode n = a.addObject().put("id", c.id()).put("name", c.name()).put("description", c.description()).put("engine", c.engine())
                    .put("applies_to", applies.path(c.id()).asInt());
            String why = !c.engine().equals("built-in") && !run.allowExternal ? "external tools are switched off for this run" : c.unavailable();
            if (why != null) n.put("unavailable", why);
            ArrayNode os = n.putArray("options");
            for (OptionSpec s : c.options()) {
                if (!settable(s)) continue;
                ObjectNode x = os.addObject().put("key", s.key()).put("type", s.type()).put("description", s.label() + (s.help() == null ? "" : " — " + s.help()));
                x.set("default", Json.valueToTree(s.def()));
                if (!s.choices().isEmpty()) x.set("choices", Json.valueToTree(s.choices().stream().map(OptionSpec.Choice::value).toList()));
            }
        }
        ObjectNode o = Json.obj();
        o.set("checks", a);
        return o;
    }

    /** Free-text options reach command lines of external tools, so a model may not set them. */
    private static boolean settable(OptionSpec s) {
        return Set.of("bool", "number", "select", "multi").contains(s.type()) && !RISKY_OPTIONS.contains(s.key());
    }

    private static ObjectNode options(AiRun run, ScanCheck c, JsonNode given) {
        ObjectNode out = Json.obj();
        for (OptionSpec s : c.options()) {
            JsonNode v = given.path(s.key());
            if (v.isMissingNode() || v.isNull()) continue;
            if (!settable(s)) throw new IllegalArgumentException("Option " + c.id() + "." + s.key() + " can only be set by the operator");
            List<String> choices = s.choices().stream().map(OptionSpec.Choice::value).toList();
            switch (s.type()) {
                case "bool" -> out.put(s.key(), v.asBoolean());
                case "number" -> out.put(s.key(), v.asDouble());
                case "select" -> {
                    if (!choices.contains(v.asText())) throw new IllegalArgumentException("Option " + c.id() + "." + s.key() + " must be one of " + choices);
                    // risk 3 adds OR conditions, which can change every row of an UPDATE
                    if (c.id().equals("sqlmap") && s.key().equals("risk") && v.asInt() > 2 && !run.allowDestructive) throw new IllegalArgumentException("sqlmap risk 3 is destructive and not allowed in this run");
                    out.put(s.key(), v.asText());
                }
                default -> {
                    Set<String> l = strings(v);
                    if (!choices.containsAll(l)) throw new IllegalArgumentException("Option " + c.id() + "." + s.key() + " accepts " + choices);
                    out.set(s.key(), Json.valueToTree(l));
                }
            }
        }
        return out;
    }

    private JsonNode runChecks(AiRun run, JsonNode args) throws Exception {
        remaining(run);
        ObjectNode body = Json.obj(), opts = body.putObject("options");
        ArrayNode ids = body.putArray("endpointIds"), checks = body.putArray("checks");
        for (String id : strings(args.path("endpoint_ids"))) {
            Endpoint e = endpoint(run, id);
            refuseDestructive(run, e.method, e.path, e.operation);
            ids.add(id);
        }
        for (String id : strings(args.path("checks"))) {
            ScanCheck c = core.scans.check(id);
            if (c == null) throw new IllegalArgumentException("Unknown check " + id + "; see list_checks");
            if (!c.engine().equals("built-in") && !run.allowExternal) throw new IllegalArgumentException("The operator switched external tools off for this run");
            checks.add(id);
            opts.set(id, options(run, c, args.path("options").path(id)));
        }
        ScanJob job = core.scans.submit(body);
        run.jobs.add(job.id);
        await(run, job::finished, waitMs(args));
        return scan(run, job);
    }

    private ObjectNode scan(AiRun run, ScanJob job) {
        ObjectNode o = Json.obj().put("job_id", job.id).put("status", job.status).put("requests", job.requests.get());
        ArrayNode cs = o.putArray("checks");
        for (ScanJob.CheckRun r : job.checks) {
            ObjectNode n = cs.addObject().put("id", r.id).put("status", r.status).put("endpoints_tested", r.targets).put("findings", r.findings);
            if (r.note != null) n.put("note", r.note);
            if (r.error != null) n.put("error", r.error);
        }
        List<Finding> fs = new ArrayList<>(job.findingsCopy());
        fs.sort(java.util.Comparator.comparingInt(f -> Finding.rank(f.severity)));
        ArrayNode a = o.putArray("findings");
        for (Finding f : fs.subList(0, Math.min(40, fs.size()))) {
            String h = origin(f.endpointId, f.host);
            a.addObject().put("ref", job.id + "/" + f.id).put("check", f.check).put("severity", f.severity).put("confidence", f.confidence).put("title", f.title)
                    .put("endpoint_id", f.endpointId).put("location", f.location).put("payload", run.redactor.text(h, Text.truncate(f.payload, 300)))
                    .put("evidence", run.redactor.text(h, Text.truncate(f.evidence, 600))).put("detail", run.redactor.text(h, Text.truncate(f.detail, 600)));
        }
        if (fs.size() > 40) o.put("more_findings", fs.size() - 40);
        return o;
    }

    private String origin(String endpointId, String fallback) {
        Endpoint e = endpointId == null ? null : core.repo.get(endpointId);
        return e == null ? String.valueOf(fallback) : e.origin;
    }

    private JsonNode getJob(AiRun run, JsonNode args) throws Exception {
        String id = ownJob(run, args);
        ScanJob s = core.scans.get(id);
        if (s != null) {
            await(run, s::finished, waitMs(args));
            return scan(run, s);
        }
        FuzzJob f = core.fuzz.get(id);
        if (f == null) throw new IllegalArgumentException("Job " + id + " is gone");
        await(run, f::finished, waitMs(args));
        return fuzz(run, f);
    }

    private static String ownJob(AiRun run, JsonNode args) {
        String id = args.path("job_id").asText();
        if (!run.jobs.contains(id)) throw new IllegalArgumentException("Unknown job " + id);
        return id;
    }

    private JsonNode stopJob(AiRun run, JsonNode args) {
        String id = ownJob(run, args);
        core.scans.cancel(id);
        core.fuzz.cancel(id);
        return Json.obj().put("job_id", id).put("status", "cancelled");
    }

    // ------------------------------------------------------------------ fuzzing

    private JsonNode smartFuzz(AiRun run, JsonNode args) throws Exception {
        int left = remaining(run);
        Endpoint e = endpoint(run, args);
        refuseDestructive(run, e.method, e.path, e.operation);
        Map<String, InsertionPoint> known = new LinkedHashMap<>();
        for (InsertionPoint p : InsertionPoints.compute(e)) known.put(p.key, p);
        Set<String> points = strings(args.path("points"));
        FuzzRequest r = new FuzzRequest();
        JsonNode own = args.path("payloads");
        int total = 0;
        if (own.isObject() && !own.isEmpty()) {
            r.pointPayloads = new LinkedHashMap<>();
            var it = own.fields();
            while (it.hasNext()) {
                var f = it.next();
                List<String> vs = new ArrayList<>();
                for (String v : strings(f.getValue())) vs.add(run.redactor.reveal(e.origin, Text.truncate(v, 20_000)));
                if (vs.size() > MAX_CUSTOM_PAYLOADS) throw new IllegalArgumentException("At most " + MAX_CUSTOM_PAYLOADS + " payloads per point");
                r.pointPayloads.put(f.getKey(), vs);
                points.add(f.getKey());
                total += vs.size();
            }
        }
        if (points.isEmpty()) {
            for (InsertionPoint p : known.values()) {
                if (p.location == ParamLocation.QUERY || p.location == ParamLocation.BODY || (p.location == ParamLocation.PATH && p.idLike)) points.add(p.key);
            }
        }
        if (points.isEmpty()) throw new IllegalArgumentException("This endpoint has no query, body or id parameters; name points explicitly (cookies, headers, path segments)");
        for (String k : points) if (!known.containsKey(k)) throw new IllegalArgumentException("Unknown insertion point " + k + "; this endpoint has " + known.keySet());
        Set<String> sets = strings(args.path("sets"));
        if (!sets.isEmpty() || r.pointPayloads == null) {
            r.payload.type = "SMART";
            r.payload.sets = new ArrayList<>(sets);
            for (String k : points) total += SmartPayloads.build(known.get(k), r.payload.sets, core.repo).size();
        }
        if (total + 2 > left) throw new IllegalArgumentException("That would send " + total + " requests but only " + left + " are left; choose fewer points or sets");
        r.endpointIds = List.of(e.id);
        r.points = new ArrayList<>(points);
        FuzzJob job = core.fuzz.submit(r).get(0);
        run.jobs.add(job.id);
        await(run, job::finished, waitMs(args));
        return fuzz(run, job);
    }

    private ObjectNode fuzz(AiRun run, FuzzJob job) {
        ObjectNode o = Json.obj().put("job_id", job.id).put("status", job.status).put("sent", job.sent).put("total", job.total);
        if (job.error != null) o.put("error", job.error);
        if (!job.warnings.isEmpty()) o.set("warnings", Json.valueToTree(job.warnings));
        String h = origin(job.endpointId, job.host);
        ObjectNode rep = FuzzAnalyzer.report(job, 25);
        for (JsonNode a : rep.path("anomalies")) {
            ObjectNode n = (ObjectNode) a;
            n.put("ref", job.id + "/" + n.path("index").asInt());
            n.put("payload", run.redactor.text(h, Text.truncate(n.path("payload").asText(), 200)));
            n.put("evidence", run.redactor.text(h, Text.truncate(n.path("evidence").asText(""), 400)));
        }
        for (JsonNode c : rep.path("clusters")) ((ObjectNode) c).put("example", run.redactor.text(h, Text.truncate(c.path("example").asText(), 100)));
        o.setAll(rep);
        // a short, targeted run is read result by result: a payload can work without looking unusual
        List<FuzzJob.Result> few;
        synchronized (job) {
            few = job.results.size() <= 40 ? new ArrayList<>(job.results) : List.of();
        }
        if (!few.isEmpty() && few.stream().anyMatch(r -> "custom".equals(r.set))) {
            ArrayNode all = o.putArray("results");
            for (FuzzJob.Result r : few) {
                String resp = core.fuzz.detail(job.id, r.idx).path("response").asText();
                int body = resp.indexOf("\r\n\r\n");
                all.addObject().put("ref", job.id + "/" + r.idx).put("point", r.run).put("payload", run.redactor.text(h, Text.truncate(String.join(" | ", r.payload.values()), 200)))
                        .put("status", r.status).put("length", r.length).put("ms", r.durationMs)
                        .put("body", run.redactor.text(h, Text.truncate(body < 0 ? "" : resp.substring(body + 4), 240)));
            }
        }
        return o;
    }

    private JsonNode fuzzResult(AiRun run, JsonNode args) {
        String id = ownJob(run, args);
        FuzzJob job = core.fuzz.get(id);
        if (job == null) throw new IllegalArgumentException(id + " is not a fuzz job");
        ObjectNode d = core.fuzz.detail(id, args.path("index").asInt());
        String h = origin(job.endpointId, job.host);
        return Json.obj().put("ref", id + "/" + args.path("index").asInt()).put("request", Text.truncate(run.redactor.message(h, d.path("request").asText()), 6000))
                .put("response", Text.truncate(run.redactor.message(h, d.path("response").asText()), 10_000));
    }

    // ------------------------------------------------------------------ single requests

    private JsonNode sendRequest(AiRun run, JsonNode args) throws Exception {
        remaining(run);
        Endpoint e = endpoint(run, args);
        String h = e.origin;
        RawRequest base = InsertionPoints.baseRequest(e);
        String session = args.path("session").asText("");
        if (!session.isEmpty() && !session.equals("original")) {
            IdorSession s = core.idor.sessions().stream().filter(x -> session.equals("anonymous") ? x.anonymous : x.id.equals(session)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown session " + session + "; see list_sessions"));
            base = IdorEngine.apply(base, s);
        }
        List<InsertionPoint> pts = new ArrayList<>();
        Map<String, String> values = new LinkedHashMap<>();
        var it = args.path("set").fields();
        while (it.hasNext()) {
            var f = it.next();
            InsertionPoint p = InsertionPoints.compute(e).stream().filter(x -> x.key.equals(f.getKey())).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown insertion point " + f.getKey() + "; see get_endpoint"));
            pts.add(p);
            values.put(p.key, run.redactor.reveal(h, f.getValue().asText()));
        }
        RawRequest b = base;
        RawRequest r = RawRequest.parse(InsertionPoints.render(base, pts, p -> Probes.encode(b, p, values.get(p.key)), "ai"));
        if (args.path("method").isTextual()) {
            r.method = args.path("method").asText().trim().toUpperCase(Locale.ROOT);
            if (!r.method.matches("[A-Z]{3,20}")) throw new IllegalArgumentException("Invalid method");
        }
        if (args.path("target").isTextual()) {
            String t = run.redactor.reveal(h, args.path("target").asText().trim());
            if (!t.startsWith("/") || t.startsWith("//") || t.matches("(?s).*[\\s\\x00-\\x1f].*")) throw new IllegalArgumentException("target must be a path on the same host, without spaces");
            r.target = t;
        }
        var hs = args.path("headers").fields();
        while (hs.hasNext()) {
            var f = hs.next();
            String n = f.getKey().trim(), v = run.redactor.reveal(h, f.getValue().asText(""));
            if (!n.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+") || v.matches("(?s).*[\\r\\n].*")) throw new IllegalArgumentException("Invalid header " + n);
            if (n.equalsIgnoreCase(ApiRepository.TOOL_HEADER) || n.equalsIgnoreCase("Content-Length")) continue;
            // a different Host header could reach another virtual host, which may not be a target
            if (n.equalsIgnoreCase("Host")) throw new IllegalArgumentException("The Host header cannot be changed");
            if (v.isEmpty()) r.removeHeader(n);
            else r.setHeader(n, v);
        }
        if (args.path("body").isTextual()) r.body = run.redactor.reveal(h, args.path("body").asText());
        String override = r.header("X-HTTP-Method-Override");
        Matcher mutation = MUTATION_FIELD.matcher(Text.nz(r.body));
        String op = mutation.find() ? mutation.group(1) : e.operation;
        refuseDestructive(run, override == null ? r.method : override.trim(), RawRequest.decode(r.target), op);
        if (run.endpointIds == null && Boolean.FALSE.equals(core.scopeCheck.apply(e.origin + r.target))) throw new IllegalArgumentException("That URL is outside the target scope");

        r.setHeader(ApiRepository.TOOL_HEADER, "ai");
        String raw = r.toRaw();
        run.direct.incrementAndGet();
        long t0 = System.nanoTime();
        RawResponse resp = core.sender.send(ScanContext.target(e), raw);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        String ref = "req-" + run.direct.get();
        run.exchanges.put(ref, new AiRun.Sent(e.id, raw, resp));
        String body = Text.nz(resp.body);
        return Json.obj().put("ref", ref).put("status", resp.status).put("ms", ms).put("length", body.length())
                .put("request", Text.truncate(run.redactor.message(h, raw), 3000)).put("response", Text.truncate(run.redactor.message(h, resp.toRaw()), 10_000));
    }

    // ------------------------------------------------------------------ reporting

    private JsonNode report(AiRun run, JsonNode args) {
        Endpoint e = endpoint(run, args);
        String sev = args.path("severity").asText().toLowerCase(Locale.ROOT);
        if (!Finding.SEVERITIES.contains(sev)) throw new IllegalArgumentException("severity must be one of " + Finding.SEVERITIES);
        String conf = args.path("confidence").asText("firm");
        if (!Set.of("certain", "firm", "tentative").contains(conf)) conf = "firm";
        String title = args.path("title").asText().trim();
        if (title.isEmpty()) throw new IllegalArgumentException("title is required");
        Finding f = Finding.of(sev, Text.truncate(title, 300)).endpoint(e).confidence(conf)
                .at(args.path("location").asText(null), args.path("payload").asText(null)).evidence(args.path("evidence").asText())
                .detail(args.path("detail").asText()).remediation(args.path("remediation").asText(null)).extra("evidence_ref", args.path("evidence_ref").asText());
        f.check = "ai";
        f.checkName = run.providerName + " · " + run.model;
        f.category = "AI";
        String at = attach(run, f, args.path("evidence_ref").asText());
        if (!e.id.equals(at)) throw new IllegalArgumentException("evidence_ref belongs to a different endpoint (" + at + ")");
        return Json.obj().put("id", run.report(f).id).put("ok", true);
    }

    /** Attaches the referenced exchange; returns the endpoint it was sent to. */
    private String attach(AiRun run, Finding f, String ref) {
        AiRun.Sent x = run.exchanges.get(ref);
        if (x != null) {
            f.request = Text.truncate(x.request(), 40_000);
            f.response = Text.truncate(x.response().toRaw(), 60_000);
            return x.endpointId();
        }
        int slash = ref.indexOf('/');
        String job = slash < 0 ? ref : ref.substring(0, slash), item = slash < 0 ? "" : ref.substring(slash + 1);
        if (run.jobs.contains(job)) {
            ScanJob s = core.scans.get(job);
            Finding g = s == null ? null : s.finding(item);
            if (g != null) {
                f.request = g.request;
                f.response = g.response;
                return g.endpointId;
            }
            FuzzJob j = core.fuzz.get(job);
            if (j != null && item.matches("\\d{1,9}")) {
                ObjectNode d = core.fuzz.detail(job, Integer.parseInt(item));
                f.request = d.path("request").asText();
                f.response = d.path("response").asText();
                return j.endpointId;
            }
        }
        throw new IllegalArgumentException("evidence_ref '" + ref + "' does not name an exchange of this run. Verify with send_request first and use the ref it returns.");
    }
}
