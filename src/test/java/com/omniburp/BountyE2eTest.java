package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.lab.BountyLab;
import com.omniburp.lab.FakeCli;
import com.omniburp.model.Endpoint;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Everything a bug bounty hunter gets out of captured traffic, through the dashboard API against a live target. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class BountyE2eTest {
    @TempDir
    static Path dir;
    private BountyLab lab;
    private OmniBurpCore core;
    private SettingsStore store;
    private String base;

    private void open() throws Exception {
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        core.oobService = lab.oob;
        String url = core.start(0);
        base = url.substring(0, url.indexOf("/?"));
        lab.browse(core.repo);
        settle();
    }

    @BeforeAll
    void setUp() throws Exception {
        lab = new BountyLab();
        store = SettingsStore.file(dir.resolve("data").resolve("settings.json"), dir.resolve("data"));
        String cli = FakeCli.install(dir).toString();
        Path guide = Files.createDirectories(dir.resolve("audit-skill"));
        Files.writeString(guide.resolve("SKILL.md"), "Always check postMessage handlers.");
        store.save(Json.write(Json.obj().put("proxyEnabled", false).put("autoDetectProxy", false).put("claudePath", cli).put("codexPath", cli).put("aiGuidePath", guide.toString())
                .put("programHeaders", "X-Bug-Bounty: tester-1").put("programRules", "Do not touch /payments.")));
        open();
    }

    @AfterAll
    void tearDown() {
        core.stop();
        lab.close();
    }

    private void settle() throws Exception {
        for (int i = 0; i < 200 && core.code.busy(); i++) Thread.sleep(20);
    }

    private String text(String method, String path, String body, int expect) throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + path)).header("X-OmniBurp-Token", core.server.token())
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(expect, r.statusCode(), r.body());
        return r.body();
    }

    private JsonNode api(String method, String path, String body) throws Exception {
        return Json.tree(text(method, path, body, 200));
    }

    private JsonNode until(String path) throws Exception {
        for (int i = 0; i < 600; i++) {
            JsonNode r = api("GET", path, null);
            if (!r.path("status").asText().matches("queued|running")) return r;
            Thread.sleep(50);
        }
        throw new AssertionError("still running: " + path);
    }

    private String id(String path) {
        return core.repo.endpoints().stream().filter(e -> e.path.equals(path)).findFirst().orElseThrow().id;
    }

    private JsonNode scan(String check, String options, String... paths) throws Exception {
        ObjectNode b = Json.obj();
        for (String p : paths) b.withArray("endpointIds").add(id(p));
        b.putArray("checks").add(check);
        b.putObject("options").set(check, Json.tree(options));
        JsonNode r = until("/api/scan/jobs/" + api("POST", "/api/scan/jobs", Json.write(b)).path("id").asText());
        assertEquals("done", r.path("checks").get(0).path("status").asText(), r.toPrettyString());
        return r.path("items");
    }

    private static ObjectNode run(String mode, String model) {
        return Json.obj().put("mode", mode).put("provider", "claude").put("model", model).put("authorized", true).put("lang", "ko").put("maxRequests", 200).put("maxMinutes", 2);
    }

    // ------------------------------------------------------------------ scanner checks

    @Test
    @Order(1)
    void newChecksFindTheFlawAndSpareTheSafeTwin() throws Exception {
        JsonNode cors = scan("cors", "{}", "/api/me", "/api/public", "/api/orders");
        assertEquals(1, cors.size(), cors.toString());
        assertEquals("high", cors.get(0).path("severity").asText());
        assertEquals(id("/api/me"), cors.get(0).path("endpointId").asText());
        JsonNode bypass = scan("access-bypass", "{}", "/admin/stats", "/admin/keys");
        assertEquals(1, bypass.size(), bypass.toString());
        assertTrue(bypass.get(0).path("title").asText().contains("trailing slash"));
        JsonNode params = scan("hidden-params", "{}", "/api/orders", "/api/public");
        assertEquals(List.of("Hidden parameter “debug”"), params.findValuesAsText("title"));
        lab.reset();
        JsonNode race = scan("race", "{}", "/api/coupon", "/api/vote");
        assertEquals(1, race.size(), race.toString());
        assertEquals(id("/api/coupon"), race.get(0).path("endpointId").asText());
        JsonNode oob = scan("oob", "{\"wait\":3,\"headers\":false}", "/api/preview", "/api/orders");
        assertTrue(oob.size() >= 1 && oob.findValuesAsText("endpointId").stream().allMatch(id("/api/preview")::equals), oob.toString());
        assertTrue(oob.toString().contains("Server-side request forgery"));
    }

    @Test
    @Order(2)
    void programHeadersAndRateApplyToEveryTool() throws Exception {
        assertTrue(lab.requests.size() > 50);
        for (String r : lab.requests) assertTrue(r.toLowerCase().contains("x-bug-bounty: tester-1"), r);
        assertTrue(text("POST", "/api/settings", "{\"programHeaders\":\"Host: evil.test\"}", 400).contains("Name: value"));
        api("POST", "/api/settings", "{\"rate\":20}");
        try {
            int before = lab.requests.size();
            long t = System.nanoTime();
            scan("cors", "{}", "/api/public", "/api/orders");
            double seconds = (System.nanoTime() - t) / 1e9;
            int sent = lab.requests.size() - before;
            assertTrue(sent >= 8 && seconds >= (sent - 1) / 20.0, sent + " requests in " + seconds + " s");
        } finally {
            api("POST", "/api/settings", "{\"rate\":0}");
        }
    }

    // ------------------------------------------------------------------ code

    @Test
    @Order(3)
    void codeLeadsToRoutesTrafficNeverShowed() throws Exception {
        JsonNode c = api("GET", "/api/code", null);
        List<String> files = c.path("files").findValuesAsText("name");
        assertTrue(files.stream().anyMatch(f -> f.endsWith("src/admin.js")) && files.stream().noneMatch(f -> f.contains("node_modules")), files.toString());
        JsonNode hidden = null;
        for (JsonNode r : c.path("routes")) if (r.path("path").asText().startsWith("/api/internal/users")) hidden = r;
        assertFalse(hidden.path("seen").asBoolean());
        assertEquals(1, c.path("missing").asInt());
        JsonNode got = api("POST", "/api/code/fetch", "{}");
        assertEquals(1, got.path("received").asInt(), got + " " + core.code.missing(f -> true) + " " + lab.requests.get(lab.requests.size() - 1));
        settle();
        assertTrue(api("GET", "/api/code", null).path("routes").toString().contains("/api/internal/export"), "the lazy script was read too");
        JsonNode p = api("POST", "/api/code/probe", Json.write(Json.obj().put("origin", lab.base()).put("path", "/api/internal/export?format=csv").put("method", "POST")));
        assertEquals("exists", p.path("verdict").asText());
        Endpoint e = core.repo.get(p.path("endpointId").asText());
        assertTrue(e.flags.contains("from-code"));
        assertEquals("missing", api("POST", "/api/code/probe", Json.write(Json.obj().put("origin", lab.base()).put("path", "/api/nothing"))).path("verdict").asText());
        assertTrue(api("GET", "/api/code/search?q=forceAdmin", null).size() >= 1);
        for (JsonNode f : c.path("files")) if (f.path("name").asText().endsWith("src/admin.js")) foldedFile(f.path("id").asText());
    }

    /** The dashboard gets the places where something was found, not the whole file, and more of it on request. */
    private void foldedFile(String id) throws Exception {
        JsonNode v = api("GET", "/api/code/files/" + id, null);
        assertTrue(v.path("found").asInt() >= 1 && v.path("rows").findValues("notes").size() >= 1, v.toString());
        int total = v.path("total").asInt();
        assertEquals(total, api("GET", "/api/code/files/" + id + "?from=0&to=" + total, null).path("rows").size());
        assertEquals(2, api("GET", "/api/code/files/" + id + "?from=1&to=3", null).path("rows").size());
        JsonNode one = api("GET", "/api/code/files/" + id + "?line=1&column=1", null);
        assertEquals(1, marked(one).size(), one.toString());
        text("GET", "/api/code/files/" + id + "?unit=nothing", null, 404);
        text("GET", "/api/code/files/nothing", null, 404);
    }

    /** The parts of a code view that stand out as what was opened. */
    private static List<String> marked(JsonNode view) {
        List<String> l = new java.util.ArrayList<>();
        for (JsonNode r : view.path("rows")) for (JsonNode p : r.path("p")) if (p.path("main").asBoolean()) l.add(r.path("n").asInt() + ": " + p.path("t").asText());
        return l;
    }

    @Test
    @Order(4)
    void everyUnitIsAuditedAndTheResultsAreKept() throws Exception {
        JsonNode before = api("GET", "/api/code/audit", null);
        int total = before.path("total").asInt();
        assertTrue(total >= 4 && before.path("audited").asInt() == 0, before.toString());
        assertTrue(before.path("skipped").has("minified"), "the bundle is covered by its originals");
        assertTrue(before.path("units").findValuesAsText("file").stream().noneMatch(f -> f.contains("vendor")));

        // stops after one unit: what it did is saved, the rest stays open
        JsonNode lazy = until("/api/ai/runs/" + api("POST", "/api/ai/runs", Json.write(run("audit", "fake-audit-lazy").put("verify", false))).path("id").asText());
        assertEquals("done", lazy.path("status").asText(), lazy.toString());
        int done = api("GET", "/api/code/audit", null).path("audited").asInt();
        assertTrue(done >= 1 && done == lazy.path("unitsDone").asInt(), "a session that made progress is followed by another");

        core.audits.clear("");
        lab.requests.clear();
        JsonNode r = until("/api/ai/runs/" + api("POST", "/api/ai/runs", Json.write(run("audit", "fake-audit"))).path("id").asText());
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        assertEquals(total, r.path("unitsTotal").asInt());
        assertEquals(total, r.path("unitsDone").asInt());
        assertTrue(r.path("summary").asText().contains("guide=true · rules=true"), r.path("summary").asText());
        JsonNode a = api("GET", "/api/code/audit", null);
        assertEquals(total, a.path("audited").asInt());
        assertEquals(3, a.path("issues").size());
        JsonNode xss = null, sqli = null;
        for (JsonNode i : a.path("issues")) {
            if (i.path("title").asText().startsWith("DOM XSS")) xss = i;
            if (i.path("title").asText().startsWith("Unprotected")) sqli = i;
        }
        assertEquals("open", xss.path("status").asText(), "reading code proves nothing");
        assertEquals(6, xss.path("line").asInt(), "the line comes from the quoted code, not from the model's count");
        assertEquals("verified", sqli.path("status").asText());
        assertEquals(1, r.path("findings").size(), "a proven issue is a finding of the run");
        JsonNode full = api("GET", "/api/code/issues/" + sqli.path("id").asText(), null);
        assertTrue(full.path("request").asText().contains("/api/internal/users") && full.path("response").asText().contains("root"));
        assertFalse((full.path("request").asText() + full.path("response").asText() + Json.write(core.audits.issue(full.path("id").asText()))).contains("alice-3f9d2c71"), "saved evidence holds no credentials");
        // the test is written out as packets with the session of the captured traffic
        JsonNode packets = full.path("example").path("requests");
        assertEquals(2, packets.size(), full.path("example").toPrettyString());
        assertTrue(packets.get(1).path("raw").asText().startsWith("GET /api/internal/users?name='%20or%20'1'='1 HTTP/1.1\r\n"), packets.get(1).path("raw").asText());
        assertTrue(packets.get(1).path("raw").asText().contains("alice-3f9d2c71") && packets.get(1).path("raw").asText().contains("X-Test: 1"), packets.get(1).path("raw").asText());
        assertTrue(packets.get(1).path("curl").asText().startsWith("curl -i") && !packets.get(1).path("incomplete").asBoolean());
        java.net.URI at = java.net.URI.create(lab.base());
        String answer = new JdkHttpSender().send(new com.omniburp.net.HttpSender.Target(at.getHost(), at.getPort(), false), packets.get(1).path("raw").asText()).body;
        assertTrue(answer.contains("root"), "the packet works as it is: " + answer);
        JsonNode open = api("GET", "/api/code/issues/" + xss.path("id").asText(), null).path("example");
        assertEquals("browser", open.path("kind").asText());
        assertEquals(lab.base() + "/#name=<img src=x onerror=alert(1)>", open.path("url").asText());
        assertFalse(full.path("repeater").asBoolean());
        assertTrue(text("POST", "/api/code/issues/" + sqli.path("id").asText() + "/repeater", "{\"index\":1}", 409).contains("Repeater"));
        List<String> sent = new ArrayList<>();
        core.repeater = (host, port, tls, raw, tab) -> sent.add(host + ":" + port + " " + tls + " " + raw.lines().findFirst().orElse("") + " | " + tab);
        api("POST", "/api/code/issues/" + sqli.path("id").asText() + "/repeater", "{\"index\":1}");
        core.repeater = null;
        assertEquals(List.of(at.getHost() + ":" + at.getPort() + " false GET /api/internal/users?name='%20or%20'1'='1 HTTP/1.1 | Unprotected user search 2"), sent);
        JsonNode code = api("GET", "/api/code/issues/" + xss.path("id").asText() + "/code", null);
        assertEquals(1, marked(code).size(), code.toString());
        assertTrue(marked(code).get(0).startsWith("6: "), marked(code).toString());
        assertEquals(xss.path("title").asText(), code.path("rows").findValues("notes").get(0).get(0).path("title").asText());
        JsonNode finding = api("GET", "/api/ai/runs/" + r.path("id").asText() + "/findings/" + r.path("findings").get(0).path("id").asText(), null);
        assertEquals(1, marked(finding.path("extra").path("code_view")).size(), "a finding carries its code: " + finding.path("extra"));
        assertTrue(text("POST", "/api/ai/runs", Json.write(run("audit", "fake-audit")), 400).contains("already"), "unchanged code is not audited twice");

        String md = text("GET", "/api/code/issues/" + sqli.path("id").asText() + "/report?lang=ko", null, 200);
        assertTrue(md.contains("## 재현 절차") && md.contains("curl -i") && md.contains("<secret-1>") && !md.contains("alice-3f9d2c71"), md);
        assertTrue(text("GET", "/api/ai/runs/" + r.path("id").asText() + "/report", null, 200).contains("## Unprotected user search"));
        String all = text("GET", "/api/code/report?lang=ko", null, 200);
        assertTrue(all.contains("DOM XSS") && all.contains("테스트 예시:") && all.contains("contentWindow.postMessage"), all);
        assertFalse(all.contains("alice-3f9d2c71") || all.contains("http://TARGET"), all);
        assessmentReport(sqli.path("id").asText(), xss.path("id").asText());

        api("POST", "/api/code/issues/" + xss.path("id").asText(), "{\"status\":\"false-positive\"}");
        JsonNode earlier = api("GET", "/api/report", null);
        core.stop();
        open();   // Burp was restarted
        JsonNode again = api("GET", "/api/code/audit", null);
        assertEquals(total, again.path("audited").asInt(), "captured code is kept too");
        assertEquals(3, again.path("issues").size());
        assertEquals("false-positive", api("GET", "/api/code/issues/" + xss.path("id").asText(), null).path("status").asText());
        JsonNode later = api("GET", "/api/report", null);
        assertEquals(earlier.path("findings").findValuesAsText("key"), later.path("findings").findValuesAsText("key"), "every result outlives the session");
        assertTrue(titled(later, "CORS").size() == 1 && later.path("findings").size() > 3);
        assertEquals("false-positive", report(later, "code-" + xss.path("id").asText()).path("state").asText());
        assertEquals(marked(code), marked(api("GET", "/api/code/issues/" + xss.path("id").asText() + "/code", null)), "the place is found again");
    }

    // ------------------------------------------------------------------ report

    private static JsonNode report(JsonNode data, String key) {
        for (JsonNode f : data.path("findings")) if (f.path("key").asText().equals(key)) return f;
        throw new AssertionError(key + " is missing: " + data.path("findings").findValuesAsText("key"));
    }

    private static List<JsonNode> titled(JsonNode data, String part) {
        List<JsonNode> l = new ArrayList<>();
        for (JsonNode f : data.path("findings")) if (f.path("title").asText().contains(part)) l.add(f);
        return l;
    }

    /** One report out of the scanner, the AI runs and the saved audits. */
    private void assessmentReport(String proven, String open) throws Exception {
        scan("cors", "{}", "/api/me", "/api/public", "/api/orders");   // found before: listed once
        JsonNode run = until("/api/ai/runs/" + api("POST", "/api/ai/runs", Json.write(run("test", "fake-confirm"))).path("id").asText());
        assertEquals("done", run.path("status").asText(), run.toPrettyString());
        JsonNode d = api("GET", "/api/report", null);
        assertFalse(d.toString().contains("alice-3f9d2c71"), "a report holds no credentials");
        assertTrue(d.toString().contains("<secret-1>"));
        assertEquals(0, d.path("running").asInt());

        List<JsonNode> cors = titled(d, "CORS");
        assertEquals(1, cors.size(), cors.toString());
        List<JsonNode> confirmed = titled(d, "Any site can read the profile");
        assertEquals(1, confirmed.size());
        assertEquals(confirmed.get(0).path("key").asText(), cors.get(0).path("coveredBy").asText(), "the AI proved the scanner's result; the report shows one of them");
        assertEquals("ai", confirmed.get(0).path("source").asText());
        assertEquals("request", confirmed.get(0).path("state").asText());

        assertEquals(1, titled(d, "Unprotected user search").size(), "a saved issue is not repeated as a finding of the run");
        JsonNode sqli = report(d, "code-" + proven);
        assertEquals("request", sqli.path("state").asText());
        assertTrue(sqli.path("request").asText().contains("/api/internal/users") && sqli.path("response").asText().contains("root"), sqli.toString());
        assertTrue(sqli.path("evidence").asText().contains("root"), sqli.toString());
        JsonNode xss = report(d, "code-" + open);
        assertEquals("code", xss.path("state").asText());
        assertEquals(6, xss.path("line").asInt());
        assertEquals(1, marked(xss).size(), "the code comes with the place marked");

        String site = cors.get(0).path("site").asText();
        assertTrue(site.matches("127\\.0\\.0\\.1:\\d+"), site);
        assertEquals(List.of(site), d.path("sites").findValuesAsText("name"));
        assertTrue(d.path("sites").get(0).path("current").asBoolean());
        assertTrue(d.path("audited").path(site).asInt() >= 4, d.path("audited").toString());
        for (JsonNode c : d.path("checks")) {
            if (c.path("id").asText().equals("cors")) assertEquals(3, c.path("endpointIds").size(), "coverage counts an endpoint once");
            if (c.path("id").asText().equals("sqlmap")) assertEquals(0, c.path("states").size(), "and says what was not run");
        }

        String doc = Json.write(Json.obj().put("lang", "ko").put("title", "점검").set("blocks", Json.arr().add(Json.obj().put("type", "h").put("level", 1).put("text", "<img src=x>"))));
        assertTrue(text("POST", "/api/report/html", doc, 200).contains("&lt;img src=x&gt;"));
        assertTrue(text("POST", "/api/report/docx", doc, 200).startsWith("PK"));
        text("POST", "/api/report/pdf", doc, 404);
    }

    // ------------------------------------------------------------------ advice

    @Test
    @Order(5)
    void adviceNamesPayloadsThatRunWithOneClick() throws Exception {
        lab.requests.clear();
        JsonNode r = until("/api/ai/runs/" + api("POST", "/api/ai/runs", Json.write(run("advise", "fake-advise"))).path("id").asText());
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        assertEquals(List.of(), lab.requests, "advice sends nothing to the target");
        JsonNode l = api("GET", "/api/ai/suggestions?endpointId=" + id("/api/orders"), null);
        assertEquals(1, l.size());
        assertEquals("high", l.get(0).path("priority").asText());
        ObjectNode b = Json.obj().put("encode", true);
        b.putArray("endpointIds").add(id("/api/orders"));
        b.putArray("points").add("QUERY:user");
        b.set("pointPayloads", l.get(0).path("payloads"));
        String job = api("POST", "/api/fuzz/jobs", Json.write(b)).path("jobs").get(0).path("id").asText();
        until("/api/fuzz/jobs/" + job);
        pathPayloads();
        assertTrue(new TreeSet<>(lab.requests).toString().contains("user=0+or+1") || lab.requests.toString().contains("user=0%20or%201"), lab.requests.toString());
    }

    /** "stats/" must arrive as a slash and "%73tats" as it is, or a recommended access rule bypass tests nothing. */
    private void pathPayloads() throws Exception {
        for (boolean syntax : new boolean[]{true, false}) {
            int before = lab.requests.size();
            ObjectNode b = Json.obj().put("encode", true).put("pathSyntax", syntax);
            b.putArray("endpointIds").add(id("/admin/stats"));
            b.putArray("points").add("PATH:segment2");
            b.putObject("pointPayloads").putArray("PATH:segment2").add("stats/").add("%73tats").add("stats;a=b").add("1' or 1=1").add("../admin/keys");
            until("/api/fuzz/jobs/" + api("POST", "/api/fuzz/jobs", Json.write(b)).path("jobs").get(0).path("id").asText());
            String sent = String.join("\n", lab.requests.subList(before, lab.requests.size()));
            assertEquals(syntax, sent.contains("GET /admin/stats/\n"), sent);
            assertEquals(syntax, sent.contains("GET /admin/%73tats\n"), sent);
            assertTrue(sent.contains("1%27") && sent.contains("..%2F"), "anything else is still encoded: " + sent);
        }
    }

    @Test
    @Order(6)
    void theWatcherAuditsNewCodeWithoutTouchingTheTarget() throws Exception {
        core.audits.clear("");
        lab.requests.clear();
        text("POST", "/api/ai/watcher", Json.write(run("audit", "fake-audit").put("on", true).put("audit", true).put("authorized", false)), 400);
        quick();
        assertTrue(api("POST", "/api/ai/watcher", Json.write(run("audit", "fake-audit").put("on", true).put("audit", true))).path("on").asBoolean());
        JsonNode a = null;
        for (int i = 0; i < 400; i++) {
            a = api("GET", "/api/code/audit", null);
            if (a.path("audited").asInt() == a.path("total").asInt()) break;
            Thread.sleep(50);
        }
        assertEquals(a.path("total").asInt(), a.path("audited").asInt(), api("GET", "/api/ai/watcher", null).toString());
        assertEquals(3, a.path("issues").size());
        assertTrue(a.path("issues").findValuesAsText("status").stream().allMatch("open"::equals));
        assertEquals(List.of(), lab.requests);
        assertFalse(api("POST", "/api/ai/watcher", "{\"on\":false}").path("on").asBoolean());
    }

    /** Shortens the watcher's pauses. */
    private void quick() throws Exception {
        for (String f : List.of("tickMs", "quietMs")) {
            var x = core.ai.watcher().getClass().getDeclaredField(f);
            x.setAccessible(true);
            x.setLong(core.ai.watcher(), 100);
        }
    }
}
