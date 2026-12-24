package com.omniburp.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.ai.AiRun;
import com.omniburp.ai.Redactor;
import com.omniburp.ai.ReportWriter;
import com.omniburp.code.AuditStore;
import com.omniburp.code.CodeFile;
import com.omniburp.code.CodeView;
import com.omniburp.code.Secrets;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.net.WsExchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanJob;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Everything an assessment report needs, from the scanner, the AI runs, the saved code audits and the captured traffic. Repeated
 * results are merged and credentials replaced by placeholders. The dashboard selects, translates and arranges it.
 */
public final class ReportData {
    private static final int MAX_REQUEST = 6000;
    private static final int MAX_RESPONSE = 2500;
    private static final Pattern PRELUDE = Pattern.compile("(?im)^" + WsExchange.PRELUDE_HEADER + ": ?(.*)\n");

    private final OmniBurpCore core;
    private final Redactor redactor = new Redactor(true);
    /** Site of each captured endpoint, by id. */
    private final Map<String, String> sites = new HashMap<>();
    /** Results by key; the first one seen is the newest. */
    private final Map<String, ObjectNode> findings = new LinkedHashMap<>();

    private ReportData(OmniBurpCore core) {
        this.core = core;
    }

    public static ObjectNode of(OmniBurpCore core) {
        return new ReportData(core).build();
    }

    private ObjectNode build() {
        ObjectNode o = Json.obj().put("version", com.omniburp.Version.VERSION).put("generatedAt", System.currentTimeMillis()).put("project", core.projects.active().name).put("projectId", core.projects.active().id);
        o.set("form", core.projects.report());
        ArrayNode eps = o.putArray("endpoints");
        for (Endpoint e : core.repo.endpoints()) {
            String site = site(e.origin);
            sites.put(e.id, site);
            eps.addObject().put("id", e.id).put("site", site).put("method", e.method).put("path", e.display()).put("kind", e.kind).put("firstSeen", e.firstSeen).put("lastSeen", e.lastSeen);
        }
        List<ScanJob> scans = core.scans.list();
        List<AiRun> runs = core.ai.list();
        List<AuditStore.Issue> issues = core.audits.issues();
        learn(scans, runs, issues);

        Map<String, AuditStore.Issue> byId = new HashMap<>();
        for (AuditStore.Issue i : issues) {
            byId.put(i.id, i);
            issue(i);
        }
        // a scanner result that an AI run confirmed and reported again is listed once, as the AI's
        Map<String, String> covered = new HashMap<>();
        for (AiRun r : runs) {
            for (Finding f : r.findingsCopy()) {
                String saved = f.extra == null ? "" : f.extra.path("issue").asText("");
                if (byId.containsKey(saved)) {   // the same flaw, kept with the code audits
                    ObjectNode n = findings.get("code-" + saved);
                    if (!n.has("evidence") && !Text.blank(f.evidence)) n.put("evidence", clean(origin(f), f.evidence));
                    continue;
                }
                String key = key("ai", f);
                add(key, "ai", f, r.id).put("ref", "/api/ai/runs/" + r.id + "/findings/" + f.id);
                String[] ref = f.extra == null ? new String[0] : f.extra.path("evidence_ref").asText("").split("/", 2);
                ScanJob j = ref.length < 2 ? null : core.scans.get(ref[0]);
                Finding proof = j == null ? null : j.finding(ref[1]);
                if (proof != null) covered.put(key("scan", proof), key);
            }
        }
        for (ScanJob j : scans) {
            for (Finding f : j.findingsCopy()) {
                String key = key("scan", f);
                ObjectNode n = add(key, "scan", f, j.id).put("ref", "/api/scan/jobs/" + j.id + "/findings/" + f.id);
                if (covered.containsKey(key)) n.put("coveredBy", covered.get(key));
            }
        }
        o.putArray("findings").addAll(findings.values());
        checks(o.putArray("checks"), scans);
        ArrayNode jobs = o.putArray("scans");
        for (ScanJob j : scans) {
            Set<String> ids = new TreeSet<>();
            j.checks.forEach(r -> ids.addAll(r.endpointIds));
            jobs.addObject().put("id", j.id).put("startedAt", j.startedAt).put("finishedAt", j.finishedAt).set("sites", Json.valueToTree(sitesOf(ids)));
        }
        ArrayNode fuzz = o.putArray("fuzz");
        for (JsonNode j : core.fuzz.summaries(0)) {
            ObjectNode n = fuzz.addObject().put("site", sites.getOrDefault(j.path("endpointId").asText(), j.path("host").asText()));
            for (String k : List.of("endpointId", "status", "sent", "startedAt", "finishedAt")) n.set(k, j.path(k));
        }
        ArrayNode ai = o.putArray("runs");
        for (AiRun r : runs) {
            ObjectNode n = ai.addObject().put("id", r.id).put("mode", r.mode).put("name", r.providerName + " · " + r.model).put("status", r.status).put("startedAt", r.startedAt).put("finishedAt", r.finishedAt);
            // null: everything in scope
            if (r.endpointIds != null) n.set("sites", Json.valueToTree(sitesOf(r.endpointIds)));
        }
        ObjectNode audited = o.putObject("audited");
        core.audits.audited().forEach((k, n) -> audited.put(site(k), n));
        o.set("sites", Json.valueToTree(allSites(o)));
        o.put("running", scans.stream().filter(j -> !j.finished()).count() + runs.stream().filter(r -> !r.finished()).count() + core.fuzz.store.running());
        return o;
    }

    // ------------------------------------------------------------------ sites

    /** What a report calls a target: host and port, or the name of the local source folder (never its full path). */
    private static String site(String origin) {
        String s = Text.nz(origin);
        if (s.startsWith("folder:")) return "folder:" + s.replaceFirst("[/\\\\]+$", "").replaceFirst("^.*[/\\\\]", "").replaceFirst("^folder:", "");
        return s.replaceFirst("^\\w+://", "").replaceFirst("[/?#].*$", "");
    }

    private static String origin(Finding f) {
        return f.url == null || !f.url.matches("^\\w+://.*") ? "" : f.url.replaceFirst("^(\\w+://[^/?#]+).*", "$1").replaceFirst("^ws", "http");
    }

    private Set<String> sitesOf(Collection<String> endpointIds) {
        Set<String> s = new TreeSet<>();
        for (String id : endpointIds) if (sites.containsKey(id)) s.add(sites.get(id));
        return s;
    }

    /** Current ones belong to this session's traffic or to the open source folder; the others are only known from audits saved earlier. */
    private List<ObjectNode> allSites(ObjectNode o) {
        Set<String> current = new TreeSet<>(sites.values()), all = new TreeSet<>();
        if (core.code.folder() != null) current.add(site("folder:" + core.code.folder()));
        for (JsonNode f : o.path("findings")) {
            all.add(f.path("site").asText());
            if (!f.path("source").asText().equals("code")) current.add(f.path("site").asText());
        }
        o.path("audited").fieldNames().forEachRemaining(all::add);
        all.addAll(current);
        return all.stream().map(s -> Json.obj().put("name", s).put("current", current.contains(s))).toList();
    }

    // ------------------------------------------------------------------ findings

    /** The same for the same result of a later run. */
    private static String key(String source, Finding f) {
        // these two name an endpoint that is only near what they found
        String place = "path".equals(f.location) ? origin(f) + f.payload : f.endpointId == null || "nuclei".equals(f.check) ? Text.nz(f.url) : f.endpointId;
        return source + "-" + Text.shortId(String.join("\n", Text.nz(f.check), f.title, place, Text.nz(f.location)));
    }

    private ObjectNode add(String key, String source, Finding f, String job) {
        ObjectNode n = findings.get(key);
        if (n != null) return n;
        String origin = origin(f);
        boolean code = f.extra != null && f.extra.path("verified").asText("").startsWith("no");
        n = Json.obj().put("key", key).put("source", source).put("job", job).put("ts", f.ts).put("severity", f.severity).put("confidence", f.confidence).put("state", code ? "code" : "request")
                .put("title", clean(origin, f.title)).put("check", f.check).put("tool", Text.nz(f.checkName)).put("cwe", ReportWriter.cwe(f));
        String file = f.extra == null ? "" : f.extra.path("code_ref").asText("").split(":")[0];
        CodeFile cf = origin.isEmpty() && !file.isEmpty() ? core.code.file(file) : null;
        n.put("site", f.endpointId != null && sites.containsKey(f.endpointId) ? sites.get(f.endpointId) : cf != null ? site(AuditStore.site(cf.origin, core.code.folder())) : site(origin));
        if ("path".equals(f.location) && !Text.blank(f.request) && !origin.isEmpty()) {
            // found at a path of its own; the endpoint only lent its headers
            RawRequest sent = RawRequest.parse(f.request);
            put(n.put("method", sent.method), origin, "url", origin + sent.target);
        } else {
            if (f.method != null) n.put("method", f.method);
            put(n, origin, "url", f.url);
            if (!"request".equals(f.location)) put(n, origin, "location", f.location);
            // a forged token is hidden like a real one and says nothing then
            if (f.payload != null && !clean(origin, f.payload).trim().matches("<secret-\\d+>")) put(n, origin, "payload", f.payload);
        }
        put(n, origin, "evidence", f.evidence);
        put(n, origin, "detail", f.detail);
        put(n, origin, "remediation", f.remediation);
        exchange(n, origin, f.request, f.response, f.evidence);
        if (f.extra != null) {
            put(n, origin, "impact", f.extra.path("impact").asText(""));
            if (f.extra.hasNonNull("code_file")) n.put("file", f.extra.path("code_file").asText()).put("line", f.extra.path("code_line").asInt());
            if (f.extra.path("code_view").isObject()) n.set("rows", f.extra.path("code_view").path("rows"));
            else put(n, origin, "code", f.extra.path("code").asText(""));
        }
        findings.put(key, n);
        return n;
    }

    private void issue(AuditStore.Issue i) {
        Endpoint e = i.endpointId == null ? null : core.repo.get(i.endpointId);
        String origin = e != null ? e.origin : i.site.startsWith("http") ? i.site : "";
        ObjectNode n = Json.obj().put("key", "code-" + i.id).put("source", "code").put("ref", i.id).put("ts", i.ts).put("severity", i.severity).put("confidence", i.status.equals("verified") ? "firm" : i.confidence)
                .put("state", i.status.equals("verified") ? "request" : i.status.equals("open") ? "code" : i.status).put("title", clean(origin, i.title)).put("check", "code").put("tool", Text.nz(i.model)).put("cwe", i.cwe)
                .put("site", site(i.site)).put("file", i.file).put("line", i.line);
        if (e != null) put(n.put("method", e.method), origin, "url", e.origin + e.path);
        put(n, origin, "location", i.route);
        put(n, origin, "payload", i.payload);
        put(n, origin, "detail", i.detail);
        put(n, origin, "flow", i.flow);
        put(n, origin, "impact", i.impact);
        put(n, origin, "test", i.test);
        put(n, origin, "note", i.note);
        put(n, origin, "remediation", i.remediation);
        exchange(n, origin, i.request, i.response, null);
        // what was proven shows the request that proved it instead
        ObjectNode example = Text.blank(i.request) ? core.examples.masked(i, redactor) : null;
        if (example != null) n.set("example", example);
        ObjectNode view = CodeView.issue(i.fileId == null ? null : core.code.file(i.fileId), List.of(), i, null);
        if (view != null) n.set("rows", view.path("rows"));
        else put(n, origin, "code", i.code);
        findings.put("code-" + i.id, n);
    }

    private void put(ObjectNode n, String origin, String name, String v) {
        if (!Text.blank(v)) n.put(name, clean(origin, v).trim());
    }

    private void exchange(ObjectNode n, String origin, String request, String response, String evidence) {
        if (!Text.blank(request)) {
            String m = message(origin, request);
            Matcher first = PRELUDE.matcher(m);
            if (first.find()) {
                n.put("before", excerpt(String.join("\n", WsExchange.decodePrelude(first.group(1))), null, MAX_RESPONSE));
                m = first.replaceFirst("");
            }
            n.put("request", excerpt(m, null, MAX_REQUEST));
        }
        if (!Text.blank(response)) n.put("response", excerpt(message(origin, response), evidence == null ? null : clean(origin, evidence), MAX_RESPONSE));
    }

    // ------------------------------------------------------------------ credentials

    /** Meets every credential once before anything is written, so that it is recognised in the texts of other findings as well. */
    private void learn(List<ScanJob> scans, List<AiRun> runs, List<AuditStore.Issue> issues) {
        List<Finding> all = new ArrayList<>();
        scans.forEach(j -> all.addAll(j.findingsCopy()));
        runs.forEach(r -> all.addAll(r.findingsCopy()));
        for (Finding f : all) {
            message(origin(f), f.request);
            message(origin(f), f.response);
        }
        for (AuditStore.Issue i : issues) message(i.site, i.request);
    }

    private String message(String origin, String raw) {
        return raw == null ? "" : Secrets.mask(redactor.message(origin, raw.replaceAll("(?im)^" + ApiRepository.TOOL_HEADER + ":.*\\r?\\n", ""))).replace("\r\n", "\n").stripTrailing();
    }

    private String clean(String origin, String s) {
        return Secrets.mask(redactor.text(origin, s));
    }

    /** The beginning of a message and, when it is long, the part that holds the evidence. */
    static String excerpt(String s, String evidence, int max) {
        if (s.length() <= max) return s;
        String e = evidence == null ? "" : evidence.lines().map(String::trim).filter(x -> x.length() >= 6).findFirst().orElse("");
        int at = e.isEmpty() ? -1 : s.indexOf(e);
        if (at < 0 || at + e.length() <= max) return s.substring(0, max) + left(s.length() - max);
        int head = max / 2, from = Math.max(head, at - max / 6), to = Math.min(s.length(), at + max / 3);
        return s.substring(0, head) + (from > head ? left(from - head) + "\n" : "") + s.substring(from, to) + (to < s.length() ? left(s.length() - to) : "");
    }

    private static String left(int n) {
        return "\n[… " + n + " …]";
    }

    // ------------------------------------------------------------------ coverage

    /** Every check with the endpoints it was run against, so that a report also says what was not tested. */
    private void checks(ArrayNode out, List<ScanJob> jobs) {
        for (ScanCheck c : core.scans.checks()) {
            ObjectNode n = out.addObject().put("id", c.id()).put("name", c.name()).put("category", c.category()).put("engine", c.engine());
            Set<String> done = new TreeSet<>(), states = new TreeSet<>();
            for (ScanJob j : jobs) {
                for (ScanJob.CheckRun r : j.checks) {
                    if (!r.id.equals(c.id())) continue;
                    states.add(r.status);
                    if (r.status.equals("done")) done.addAll(r.endpointIds);
                    if (!r.status.equals("done") && (r.error != null || r.note != null)) n.put("note", r.error != null ? r.error : r.note);
                }
            }
            n.set("states", Json.valueToTree(states));
            n.set("endpointIds", Json.valueToTree(done));
        }
    }
}
