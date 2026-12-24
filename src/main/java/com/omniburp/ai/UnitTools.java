package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.AuditStore;
import com.omniburp.code.CodeBase;
import com.omniburp.code.CodeFile;
import com.omniburp.code.CodeHit;
import com.omniburp.code.CodeScope;
import com.omniburp.code.CodeUnits;
import com.omniburp.code.CodeView;
import com.omniburp.code.Secrets;
import com.omniburp.model.Endpoint;
import com.omniburp.scan.Finding;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * The code audit, unit by unit: OmniBurp hands out every unit and keeps the books, so nothing is skipped because a model found
 * something more interesting. Conclusions are saved at once and survive an interrupted run.
 */
final class UnitTools {
    private static final Set<String> VERDICTS = Set.of("vulnerable", "clean", "unclear", "library");
    private static final int OPEN_AT_ONCE = 4;
    private static final int HAND_OUT = 24_000;

    private final OmniBurpCore core;
    private final AiTools base;

    UnitTools(OmniBurpCore core, AiTools base) {
        this.core = core;
        this.base = base;
        Predicate<AiRun> audit = r -> r.mode.equals("audit");
        Predicate<AiRun> saved = r -> !visibleIssues(r).isEmpty();
        base.add("next_units", "Get the next code units to audit (functions, classes or bundled modules, libraries left out), with leads found in them and the endpoints they call. Submit each one with submit_unit before asking for more.",
                "{\"count\":{\"type\":\"integer\",\"description\":\"1-4, default 2\"}}", audit, this::next);
        base.add("submit_unit", "Save your conclusion about one unit. Every unit you were given needs one. 'clean' means you read it and found nothing; 'library' means third-party code; 'unclear' means a flaw depends on code you could not see.",
                "{\"unit_id\":{\"type\":\"string\"},\"verdict\":{\"type\":\"string\",\"enum\":[\"vulnerable\",\"clean\",\"unclear\",\"library\"]},\"note\":{\"type\":\"string\",\"description\":\"one sentence: what the unit does and why you concluded this\"},"
                        + "\"issues\":{\"type\":\"array\",\"description\":\"required for 'vulnerable'\",\"items\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"severity\":{\"type\":\"string\",\"enum\":[\"critical\",\"high\",\"medium\",\"low\",\"info\"]},"
                        + "\"confidence\":{\"type\":\"string\",\"enum\":[\"firm\",\"tentative\"],\"description\":\"firm only if you followed the whole path from input to effect\"},\"vuln_class\":{\"type\":\"string\"},\"cwe\":{\"type\":\"string\"},"
                        + "\"line\":{\"type\":\"integer\"},\"column\":{\"type\":\"integer\"},\"snippet\":{\"type\":\"string\",\"description\":\"the vulnerable expression, copied exactly from the unit\"},\"flow\":{\"type\":\"string\",\"description\":\"source → … → sink\"},\"detail\":{\"type\":\"string\"},"
                        + "\"payload\":{\"type\":\"string\"},\"test\":{\"type\":\"string\",\"description\":\"how to prove it against the running application, step by step\"},\"example\":" + TestExamples.SCHEMA + ",\"route\":{\"type\":\"string\",\"description\":\"METHOD /path it concerns\"},\"endpoint_id\":{\"type\":\"string\"},"
                        + "\"impact\":{\"type\":\"string\"},\"remediation\":{\"type\":\"string\"}},\"required\":[\"title\",\"severity\",\"snippet\",\"flow\",\"detail\",\"test\",\"example\"]}}}",
                audit, this::submit, "unit_id", "verdict", "note");
        base.add("list_issues", "Vulnerabilities that code audits saved for these targets. Those with status open were only read in the code; proving them is worth more than looking for new ones.",
                "{\"status\":{\"type\":\"string\",\"enum\":[\"open\",\"verified\",\"false-positive\",\"fixed\"]},\"offset\":{\"type\":\"integer\"},\"limit\":{\"type\":\"integer\",\"description\":\"default 30, at most 100\"}}", saved, this::issues);
        base.add("verify_issue", "Record what a real request showed about a saved issue. 'verified' needs evidence_ref: the exchange of this run that proves it.",
                "{\"issue_id\":{\"type\":\"string\"},\"status\":{\"type\":\"string\",\"enum\":[\"verified\",\"false-positive\",\"open\"]},\"note\":{\"type\":\"string\",\"description\":\"what you sent, what came back, and what that means\"},\"evidence\":{\"type\":\"string\",\"description\":\"the response excerpt that proves it\"},\"evidence_ref\":{\"type\":\"string\"}}",
                r -> r.sends() && (audit.test(r) || saved.test(r)), this::verify, "issue_id", "status", "note");
    }

    private String site(String origin) {
        return AuditStore.site(origin, core.code.folder());
    }

    /** Units this run would audit: those without a saved result, or all of them; {@code scope} null stands for all code. */
    List<CodeUnits.Unit> pending(AiRun run, CodeScope scope, boolean again) {
        List<CodeUnits.Unit> l = scope == null ? CodeUnits.of(core.code, base.audit.visible(run)) : scope.pick(core.code, core.repo, base.audit.visible(run)).stream().map(CodeScope.Pick::unit).toList();
        return l.stream().filter(u -> u.skip() == null && (again || !audited(u, 0))).toList();
    }

    /** Whether a result was saved at or after {@code since}. */
    private boolean audited(CodeUnits.Unit u, long since) {
        AuditStore.Result r = core.audits.result(site(u.origin()), u.id());
        return r != null && r.ts >= since;
    }

    /** What an interrupted run had not finished, as far as the code still exists and no other run has audited it since. */
    List<CodeUnits.Unit> left(AiRun run) {
        List<String> keys = run.unitsLeft();
        if (keys.isEmpty()) return List.of();
        if (run.allowSource && core.code.folder() == null && keys.stream().anyMatch(k -> k.startsWith("\n"))) throw new IllegalArgumentException("This audit includes a source folder. Load the folder again in the code audit view, then continue.");
        Map<String, CodeUnits.Unit> known = new java.util.HashMap<>();
        for (CodeUnits.Unit u : CodeUnits.of(core.code, base.audit.visible(run))) if (u.skip() == null) known.put(AiRun.key(u), u);
        return keys.stream().map(known::get).filter(u -> u != null && !audited(u, run.again ? run.createdAt : 0)).toList();
    }

    /** Whether other runs have audited everything an interrupted run had left. */
    boolean overtaken(AiRun run) {
        List<String> keys = run.unitsLeft();
        long since = run.again ? run.createdAt : 0;
        return !keys.isEmpty() && keys.stream().allMatch(k -> {
            int n = k.indexOf('\n');
            AuditStore.Result r = core.audits.result(site(n == 0 ? null : k.substring(0, n)), k.substring(n + 1));
            return r != null && r.ts >= since;
        });
    }

    /** What a scope covers, before anything is started. */
    ObjectNode preview(AiRun run, CodeScope scope) {
        ObjectNode o = Json.obj();
        ArrayNode a = o.putArray("units");
        Map<String, Integer> skipped = new java.util.TreeMap<>();
        Set<String> covered = new java.util.HashSet<>(), files = new java.util.HashSet<>();
        int total = 0, done = 0;
        for (CodeScope.Pick p : scope.pick(core.code, core.repo, base.audit.visible(run))) {
            CodeUnits.Unit u = p.unit();
            if (p.endpointId() != null) covered.add(p.endpointId());
            if (u.skip() != null) {
                skipped.merge(u.skip(), 1, Integer::sum);
                continue;
            }
            total++;
            files.add(u.fileId());
            boolean known = audited(u, 0);
            if (known) done++;
            if (a.size() >= 300) continue;
            ObjectNode n = a.addObject().put("id", u.id()).put("fileId", u.fileId()).put("file", u.file()).put("name", u.name()).put("line", u.line()).put("column", u.column()).put("size", u.size()).put("why", p.why()).put("audited", known);
            if (p.endpointId() != null) n.put("endpointId", p.endpointId());
        }
        o.put("total", total).put("audited", done).put("files", files.size());
        o.set("skipped", Json.valueToTree(skipped));
        o.set("without", Json.valueToTree(scope.endpointIds().stream().filter(id -> !covered.contains(id)).toList()));
        // selected, but not part of this run
        int hidden = 0, folder = 0;
        if (!scope.fileIds().isEmpty() || !scope.unitIds().isEmpty()) {
            for (CodeScope.Pick p : new CodeScope(Set.of(), scope.fileIds(), scope.unitIds()).pick(core.code, core.repo, base.audit.visible(run).negate())) {
                if (p.unit().skip() != null) continue;
                if (p.unit().origin() == null) folder++;
                else hidden++;
            }
        }
        return o.put("outOfScope", hidden).put("folder", folder);
    }

    // ------------------------------------------------------------------ units

    private JsonNode next(AiRun run, JsonNode args) {
        ObjectNode o = Json.obj();
        ArrayNode a = o.putArray("units");
        synchronized (run.units) {
            if (run.unitsOut.size() >= OPEN_AT_ONCE) throw new IllegalStateException("Submit the units you already have first: " + run.unitsOut.keySet());
            int n = Math.max(1, Math.min(OPEN_AT_ONCE - run.unitsOut.size(), args.path("count").asInt(2))), size = 0;
            while (a.size() < n && !run.units.isEmpty() && run.sessionUnits < run.sessionLimit) {
                CodeUnits.Unit u = run.units.peek();
                CodeFile f = core.code.file(u.fileId());
                if (f == null || u.to() > f.text().length()) {   // the file was replaced meanwhile; its new version is queued by a later run
                    run.units.poll();
                    run.unitsGone++;
                    continue;
                }
                if (!a.isEmpty() && size + u.size() > HAND_OUT) break;
                size += u.size();
                run.units.poll();
                run.unitsOut.put(u.id(), u);
                run.sessionUnits++;
                a.add(describe(run, f, u));
            }
            o.put("left_in_this_session", Math.min(run.units.size(), Math.max(0, run.sessionLimit - run.sessionUnits)));
        }
        if (a.isEmpty()) o.put("done", true);
        return o;
    }

    private ObjectNode describe(AiRun run, CodeFile f, CodeUnits.Unit u) {
        String origin = Text.nz(u.origin());
        String code = f.text().substring(u.from(), u.to());
        ObjectNode n = Json.obj().put("unit_id", u.id()).put("file_id", f.id).put("file", f.name).put("lang", f.lang).put("starts_at_line", u.line()).put("starts_at_column", u.column());
        if (!u.outer().isEmpty()) n.put("nested_in", u.outer());
        List<CodeHit> leads = CodeUnits.leads(f, u);
        ArrayNode ls = n.putArray("leads"), eps = n.putArray("calls");
        for (CodeHit h : leads) {
            if (h.type().equals("route")) continue;
            JsonNode m = CodeBase.masked(h);
            if (ls.size() < 20) ls.addObject().put("type", h.type()).put("title", h.title()).put("line", h.line()).put("column", h.column()).put("value", Text.truncate(m.path("value").asText(), 400));
        }
        List<CodeHit> routes = leads.stream().filter(h -> h.type().equals("route")).limit(20).toList();
        if (!routes.isEmpty()) {
            List<Endpoint> known = base.targets(run);
            for (CodeHit h : routes) {
                ObjectNode r = eps.addObject().put("method", h.method()).put("path", h.value());
                known.stream().filter(e -> (u.origin() == null || e.origin.equals(u.origin())) && CodeBase.matches(h.value(), e.path) && (h.method() == null || h.method().equals(e.method))).findFirst().ifPresent(e -> r.put("endpoint_id", e.id));
            }
        }
        n.put("code", run.redact ? run.redactor.text(origin, Secrets.mask(code)) : code);
        return n;
    }

    private JsonNode submit(AiRun run, JsonNode args) {
        String id = args.path("unit_id").asText(), verdict = args.path("verdict").asText();
        CodeUnits.Unit u = run.unitsOut.get(id);
        if (u == null) throw new IllegalArgumentException("Unit " + id + " was not handed out, or is already submitted");
        if (!VERDICTS.contains(verdict)) throw new IllegalArgumentException("verdict must be one of " + VERDICTS);
        JsonNode given = args.path("issues");
        if (verdict.equals("vulnerable") && given.isEmpty()) throw new IllegalArgumentException("verdict 'vulnerable' needs at least one entry in issues");
        if (!given.isEmpty() && Set.of("clean", "library").contains(verdict)) throw new IllegalArgumentException("A " + verdict + " unit has no issues; use 'vulnerable' or 'unclear'");
        CodeFile f = core.code.file(u.fileId());
        List<AuditStore.Issue> issues = new ArrayList<>();
        for (JsonNode g : given) {
            if (issues.size() >= 20) break;
            issues.add(issue(run, u, f, g));
        }
        AuditStore.Result r = new AuditStore.Result();
        r.unit = u.id();
        r.file = u.file();
        r.name = u.name();
        r.line = u.line();
        r.verdict = verdict;
        r.note = Secrets.mask(Text.truncate(args.path("note").asText(), 1000));
        r.model = run.model;
        List<AuditStore.Issue> saved = core.audits.record(site(u.origin()), r, issues);
        synchronized (run.units) {
            run.unitsOut.remove(id);
        }
        run.unitsDone.incrementAndGet();
        ObjectNode o = Json.obj().put("saved", true).put("verdict", verdict);
        ArrayNode a = o.putArray("issues");
        for (AuditStore.Issue i : saved) {
            run.issueIds.add(i.id);
            a.addObject().put("issue_id", i.id).put("title", i.title).put("status", i.status);
        }
        return o;
    }

    private AuditStore.Issue issue(AiRun run, CodeUnits.Unit u, CodeFile f, JsonNode g) {
        AuditStore.Issue i = new AuditStore.Issue();
        i.title = Secrets.mask(Text.truncate(g.path("title").asText().trim(), 300));
        i.severity = g.path("severity").asText().toLowerCase(java.util.Locale.ROOT);
        if (i.title.isEmpty() || !Finding.SEVERITIES.contains(i.severity)) throw new IllegalArgumentException("Every issue needs a title and a severity of " + Finding.SEVERITIES);
        String snippet = g.path("snippet").asText().trim();
        locate(i, u, f, snippet, g.path("line").asInt(0), g.path("column").asInt(1));
        i.confidence = g.path("confidence").asText("tentative").equals("firm") ? "firm" : "tentative";
        i.fileId = u.fileId();
        i.file = u.file();
        i.name = u.name();
        i.lang = u.lang();
        i.vulnClass = Text.truncate(g.path("vuln_class").asText(""), 100);
        i.cwe = g.path("cwe").asText("").matches("(?i)CWE-\\d{1,5}") ? g.path("cwe").asText().toUpperCase(java.util.Locale.ROOT) : "";
        i.flow = text(g, "flow", 3000);
        i.detail = text(g, "detail", 6000);
        i.payload = text(g, "payload", 3000);
        i.test = text(g, "test", 4000);
        i.example = TestExamples.clean(g.path("example"));
        i.impact = text(g, "impact", 2000);
        i.remediation = text(g, "remediation", 3000);
        i.route = text(g, "route", 300);
        i.model = run.model;
        String ep = g.path("endpoint_id").asText("");
        Endpoint e = ep.isEmpty() ? null : core.repo.get(ep);
        if (e != null && base.targets(run).contains(e)) i.endpointId = ep;
        return i;
    }

    private static String text(JsonNode g, String k, int max) {
        return Secrets.mask(Text.truncate(g.path(k).asText(""), max));
    }

    /** The place is taken from the quoted code, because models miscount lines; code that is not there is not accepted. */
    private static void locate(AuditStore.Issue i, CodeUnits.Unit u, CodeFile f, String snippet, int line, int column) {
        if (f == null) throw new IllegalArgumentException("The file changed meanwhile; submit the unit as unclear");
        String code = f.text().substring(u.from(), Math.min(u.to(), f.text().length()));
        int at = -1, len = 0;
        if (snippet.length() >= 4) {
            // whitespace may differ, and masked credentials read differently from the original
            String first = snippet.contains("characters hidden]") || snippet.contains("<secret-") ? snippet.replaceFirst("(?s)([\\w$-]{0,6}…\\[|<secret-).*", "") : snippet;
            StringBuilder re = new StringBuilder();
            for (String w : first.trim().split("\\s+")) re.append(re.length() == 0 ? "" : "\\s*").append(java.util.regex.Pattern.quote(w));
            var m = java.util.regex.Pattern.compile(re.toString()).matcher(code);
            int want = line > 0 ? f.offsetOf(line, column) - u.from() : 0;
            while (re.length() > 4 && m.find()) {
                if (at < 0 || Math.abs(m.start() - want) < Math.abs(at - want)) {
                    at = m.start();
                    len = m.end() - m.start();
                }
            }
        }
        if (at < 0) throw new IllegalArgumentException("snippet does not occur in unit " + u.id() + ": copy the vulnerable expression exactly from its code");
        CodeView.mark(i, f, u.from() + at, u.from() + at + len);
        i.offset = at;
        int a = Math.max(0, at - 500), b = Math.min(code.length(), at + Math.min(len, 1500) + 500);
        i.code = Secrets.mask((a > 0 ? "… " : "") + code.substring(a, b) + (b < code.length() ? " …" : ""));
    }

    // ------------------------------------------------------------------ issues

    private List<AuditStore.Issue> visibleIssues(AiRun run) {
        Set<String> sites = new java.util.HashSet<>();
        for (Endpoint e : base.targets(run)) sites.add(e.origin);
        if (run.allowSource && core.code.folder() != null) sites.add(site(null));
        return core.audits.issues().stream().filter(i -> sites.contains(i.site)).toList();
    }

    private JsonNode issues(AiRun run, JsonNode args) {
        String st = args.path("status").asText("");
        List<AuditStore.Issue> l = visibleIssues(run).stream().filter(i -> st.isEmpty() || i.status.equals(st)).toList();
        int off = Math.max(0, args.path("offset").asInt(0)), lim = Math.max(1, Math.min(100, args.path("limit").asInt(30)));
        ObjectNode o = Json.obj().put("total", l.size());
        ArrayNode a = o.putArray("issues");
        for (AuditStore.Issue i : l.subList(Math.min(off, l.size()), Math.min(l.size(), off + lim))) {
            ObjectNode n = a.addObject().put("issue_id", i.id).put("status", i.status).put("severity", i.severity).put("confidence", i.confidence).put("title", i.title).put("file_id", i.fileId).put("file", i.file).put("line", i.line)
                    .put("flow", i.flow).put("detail", Text.truncate(i.detail, 1500)).put("payload", i.payload).put("test", i.test).put("route", i.route);
            if (i.example != null) n.set("example", i.example);
            if (i.endpointId != null) n.put("endpoint_id", i.endpointId);
            if (!i.note.isEmpty()) n.put("note", i.note);
        }
        if (off + lim < l.size()) o.put("next_offset", off + lim);
        return o;
    }

    private JsonNode verify(AiRun run, JsonNode args) {
        String id = args.path("issue_id").asText(), status = args.path("status").asText(), ref = args.path("evidence_ref").asText("");
        AuditStore.Issue i = visibleIssues(run).stream().filter(x -> x.id.equals(id)).findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown issue " + id));
        if (!Set.of("verified", "false-positive", "open").contains(status)) throw new IllegalArgumentException("status must be verified, false-positive or open");
        String note = Secrets.mask(Text.truncate(args.path("note").asText(), 3000));
        if (!status.equals("verified")) {
            core.audits.update(id, x -> {
                x.status = status;
                x.note = note;
            });
            return Json.obj().put("ok", true).put("status", status);
        }
        if (ref.isEmpty()) throw new IllegalArgumentException("evidence_ref is required for 'verified'");
        Finding f = Finding.of(i.severity, i.title).confidence("firm").at(i.route.isEmpty() ? null : i.route, i.payload).evidence(args.path("evidence").asText(note))
                .detail(i.detail + (i.flow.isEmpty() ? "" : "\n\n" + i.flow) + "\n\n" + note).remediation(i.remediation)
                .extra("evidence_ref", ref).extra("impact", i.impact).extra("cwe", i.cwe).extra("code_file", i.file).extra("code", i.code).extra("issue", i.id);
        f.extra.put("code_line", i.line);
        if (i.view != null) f.extra.set("code_view", i.view);
        String at = base.attach(run, f, ref);
        Endpoint e = at == null ? null : core.repo.get(at);
        if (e == null) throw new IllegalArgumentException("evidence_ref points to a route that does not exist on the target");
        f.endpoint(e);
        f.check = "ai";
        f.checkName = run.providerName + " · " + run.model;
        f.category = "AI";
        // the saved copy outlives this session, so it never contains credentials
        Redactor mask = new Redactor(true);
        String req = mask.message(e.origin, f.request), resp = mask.message(e.origin, f.response);
        core.audits.update(id, x -> {
            x.status = "verified";
            x.note = note;
            x.endpointId = e.id;
            x.request = Text.truncate(req, 20_000);
            x.response = Text.truncate(resp, 20_000);
        });
        return Json.obj().put("ok", true).put("status", status).put("finding", run.report(f).id);
    }

    /** What an interrupted session had not finished goes back to the front of the queue. */
    static void requeue(AiRun run) {
        synchronized (run.units) {
            Map<String, CodeUnits.Unit> open = new LinkedHashMap<>(run.unitsOut);
            run.unitsOut.clear();
            List<CodeUnits.Unit> l = new ArrayList<>(open.values());
            for (int i = l.size() - 1; i >= 0; i--) run.units.addFirst(l.get(i));
        }
    }
}
