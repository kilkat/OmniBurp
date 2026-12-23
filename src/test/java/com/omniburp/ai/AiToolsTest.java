package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.lab.ProtocolCrawler;
import com.omniburp.lab.ProtocolLab;
import com.omniburp.model.Endpoint;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.WsExchange;
import com.omniburp.report.ReportData;
import com.omniburp.scan.ScanJob;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.function.Executable;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What a model can and cannot do through the MCP tools. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AiToolsTest {
    private ProtocolLab lab;
    private OmniBurpCore core;
    private AiTools tools;

    @BeforeAll
    void setUp() throws Exception {
        lab = new ProtocolLab();
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        new ProtocolCrawler(core.repo, lab).crawl();
        tools = new AiTools(core);
    }

    @AfterAll
    void tearDown() {
        core.stop();
        lab.close();
    }

    private static AiRun run() {
        AiRun r = new AiRun();
        r.status = "running";
        r.providerName = "test";
        r.maxRequests = 500;
        r.maxMinutes = 5;
        r.allowExternal = true;
        r.redactor = new Redactor(true);
        return r;
    }

    private JsonNode call(AiRun r, String tool, String args) throws Exception {
        return Json.tree(tools.call(r, tool, Json.tree(args)));
    }

    private static String refused(Executable e) {
        return assertThrows(RuntimeException.class, e).getMessage();
    }

    private String id(String path, String operation) {
        return core.repo.endpoints().stream().filter(e -> e.path.equals(path) && java.util.Objects.equals(e.operation, operation)).findFirst().orElseThrow().id;
    }

    private String record(String method, String url, Boolean inScope, String body) {
        ObservedExchange x = ObservedExchange.of(method, url, 200, null).header("Cookie", "sid=c00kie-value-123; lang=ko").header("Authorization", "Bearer opaque-token-456");
        if (body != null) x.body("application/json", body);
        x.responseBody = "{\"access_token\":\"fresh-token-789\",\"name\":\"kim\",\"echo\":\"c00kie-value-123\"}";
        x.inScope = inScope;
        String mode = core.settings.get().captureMode;
        core.settings.update(Json.obj().put("captureMode", "all"));
        assertTrue(core.repo.record(x));
        core.settings.update(Json.obj().put("captureMode", mode));
        return core.repo.endpoints().stream().filter(e -> e.method.equals(method) && core.repo.get(e.id).latest().url.equals(url)).findFirst().orElseThrow().id;
    }

    @Test
    void onlyTargetsCanBeTouched() throws Exception {
        String outside = record("GET", "http://other.test/api/a", false, null), unknown = record("GET", "http://unscoped.test/api/a", null, null);
        AiRun r = run();
        String all = call(r, "list_endpoints", "{\"limit\":150}").toString();
        assertFalse(all.contains(outside) || all.contains(unknown), "a run without a selection covers the target scope only");
        assertTrue(all.contains(id("/live", "getUser")));
        for (String tool : List.of("get_endpoint", "send_request", "smart_fuzz")) {
            assertTrue(refused(() -> call(r, tool, "{\"endpoint_id\":\"" + outside + "\"}")).contains("not one of this run's targets"));
        }
        assertTrue(refused(() -> call(r, "run_checks", "{\"endpoint_ids\":[\"" + outside + "\"],\"checks\":[\"sqli\"]}")).contains("not one of"));
        r.endpointIds = Set.of(id("/upload", null));
        assertEquals(1, call(r, "list_endpoints", "{}").path("total").asInt());
        assertTrue(refused(() -> call(r, "get_endpoint", "{\"endpoint_id\":\"" + id("/live", "getUser") + "\"}")).contains("not one of"));
        // the host is fixed, whatever the model writes
        AiRun s = run();
        String page = id("/search.jsp", null);
        for (String t : List.of("http://evil.test/", "//evil.test/", "evil", "/a b", "/a\\r\\nX: y")) {
            refused(() -> call(s, "send_request", "{\"endpoint_id\":\"" + page + "\",\"target\":\"" + t + "\"}"));
        }
        assertTrue(refused(() -> call(s, "send_request", "{\"endpoint_id\":\"" + page + "\",\"headers\":{\"Host\":\"evil.test\"}}")).contains("Host"));
        assertEquals(0, tools.used(s));
    }

    @Test
    void destructiveRequestsNeedPermission() throws Exception {
        String del = record("DELETE", lab.base() + "/api/users/7", true, null), page = id("/search.jsp", null), gql = id("/graphql", "query userByName");
        AiRun r = run();
        assertTrue(refused(() -> call(r, "smart_fuzz", "{\"endpoint_id\":\"" + del + "\"}")).contains("destructive"));
        assertTrue(refused(() -> call(r, "run_checks", "{\"endpoint_ids\":[\"" + del + "\"],\"checks\":[\"idor\"]}")).contains("destructive"));
        assertTrue(refused(() -> call(r, "send_request", "{\"endpoint_id\":\"" + page + "\",\"method\":\"delete\"}")).contains("destructive"));
        assertTrue(refused(() -> call(r, "send_request", "{\"endpoint_id\":\"" + page + "\",\"headers\":{\"X-HTTP-Method-Override\":\"DELETE\"}}")).contains("destructive"));
        assertTrue(refused(() -> call(r, "send_request", "{\"endpoint_id\":\"" + page + "\",\"target\":\"/account/%64elete?id=1\"}")).contains("destructive"));
        assertTrue(refused(() -> call(r, "send_request", Json.write(Json.obj().put("endpoint_id", gql).put("body", "{\"query\":\"mutation { deleteUser(id: 1) { id } }\"}")))).contains("destructive"));
        assertTrue(refused(() -> call(r, "run_checks", "{\"endpoint_ids\":[\"" + page + "\"],\"checks\":[\"sqlmap\"],\"options\":{\"sqlmap\":{\"risk\":\"3\"}}}")).contains("destructive"));
        r.allowDestructive = true;
        assertEquals(404, call(r, "send_request", "{\"endpoint_id\":\"" + del + "\"}").path("status").asInt());
        for (String ok : List.of("/api/deleted-items", "/api/undeletable", "/removal-guide", "/products")) assertFalse(AiTools.destructive("GET", ok, null), ok);
        for (String bad : List.of("/api/deleteUser", "/user/remove", "/bulk_delete", "/Account/LogOut", "/auth/logout", "/api/userDelete")) assertTrue(AiTools.destructive("POST", bad, null), bad);
    }

    @Test
    void credentialsAreMaskedAndRestored() throws Exception {
        String e = record("POST", "http://127.0.0.1:" + URI.create(lab.base()).getPort() + "/api/login", true, "{\"user\":\"kim\",\"password\":\"hunter2!\"}");
        AiRun r = run();
        String seen = call(r, "get_endpoint", "{\"endpoint_id\":\"" + e + "\"}").toString();
        for (String s : List.of("c00kie-value-123", "opaque-token-456", "hunter2!", "fresh-token-789")) assertFalse(seen.contains(s), s + " in " + seen);
        assertTrue(seen.contains("kim") && seen.contains("lang=ko"), "ordinary values stay readable");
        String masked = r.redactor.message(core.repo.get(e).origin, "GET / HTTP/1.1\r\nAuthorization: Bearer opaque-token-456\r\n\r\n");
        String ref = masked.replaceAll("(?s).*(<secret-\\d+>).*", "$1");
        JsonNode x = call(r, "send_request", Json.write(Json.obj().put("endpoint_id", e).put("body", "{\"t\":\"" + ref + "\"}")));
        assertFalse(x.toString().contains("opaque-token-456"));
        assertTrue(r.exchanges.get(x.path("ref").asText()).request().contains("{\"t\":\"opaque-token-456\"}"), "the target receives the real value");
        ObjectNode fuzz = Json.obj().put("endpoint_id", e);
        fuzz.putObject("payloads").putArray("BODY:/user").add(ref).add("x");
        String fuzzed = call(r, "smart_fuzz", Json.write(fuzz)).toString();
        assertTrue(fuzzed.contains(ref) && !fuzzed.contains("opaque-token-456"), fuzzed);
        String ws = id("/live", "getUser");
        assertTrue(refused(() -> call(r, "send_request", Json.write(Json.obj().put("endpoint_id", ws).put("body", ref)))).contains("not sent to"), "credentials stay with their host");
        // a WebSocket repeats the messages before it, and the first one often signs in
        String first = "{\"type\":\"auth\",\"token\":\"s0cket-token-321\"}", up = "GET /live HTTP/1.1\r\nUpgrade: websocket\r\n" + WsExchange.PRELUDE_HEADER + ": ";
        String shown = r.redactor.message("http://ws.test", up + WsExchange.encodePrelude(List.of(first, "{\"type\":\"hello\"}")) + "\r\n\r\n{\"id\":1}");
        assertTrue(shown.contains("auth") && shown.contains("hello") && shown.contains("<secret-"), shown);
        for (String s : List.of("s0cket-token-321", WsExchange.encodePrelude(List.of(first)).substring(0, 20))) assertFalse(shown.contains(s), shown);
        String back = r.redactor.reveal("http://ws.test", shown.replaceAll("(?s).*" + WsExchange.PRELUDE_HEADER + ": ([^\r]*).*", "$1"));
        assertEquals(List.of(first, "{\"type\":\"hello\"}"), WsExchange.decodePrelude(back), "and can be sent as shown");
        AiRun open = run();
        open.redactor = new Redactor(false);
        assertTrue(call(open, "get_endpoint", "{\"endpoint_id\":\"" + e + "\"}").toString().contains("hunter2!"));
    }

    @Test
    void anAssessmentReportShowsWhatAWebSocketSentFirst() throws Exception {
        ObjectNode b = Json.obj();
        b.putArray("endpointIds").add(id("/live", "getUser"));
        b.putArray("checks").add("sqli");
        ScanJob j = core.scans.submit(b);
        for (int i = 0; i < 600 && !j.finished(); i++) Thread.sleep(50);
        List<JsonNode> l = new java.util.ArrayList<>();
        for (JsonNode f : ReportData.of(core).path("findings")) if (f.path("job").asText().equals(j.id)) l.add(f);
        assertFalse(l.isEmpty(), "the lab's WebSocket is injectable");
        for (JsonNode f : l) {
            assertEquals("{\"type\":\"hello\"}", f.path("before").asText(), f.toString());
            assertTrue(f.path("request").asText().contains("getUser") && !f.path("request").asText().contains("X-OmniBurp-"), f.path("request").asText());
        }
    }

    @Test
    void budgetsAndOptionsAreEnforced() throws Exception {
        String ws = id("/live", "getUser"), page = id("/search.jsp", null);
        AiRun r = run();
        r.maxRequests = 20;
        assertTrue(refused(() -> call(r, "smart_fuzz", "{\"endpoint_id\":\"" + page + "\",\"points\":[\"QUERY:q\"]}")).contains("only 20 are left"));
        for (int i = 0; i < 20; i++) call(r, "send_request", "{\"endpoint_id\":\"" + page + "\",\"set\":{\"QUERY:q\":\"" + i + "\"}}");
        assertTrue(refused(() -> call(r, "send_request", "{\"endpoint_id\":\"" + page + "\"}")).contains("budget"));
        AiRun o = run();
        JsonNode checks = call(o, "list_checks", "{\"endpoint_ids\":[\"" + page + "\"]}").path("checks");
        for (JsonNode c : checks) for (JsonNode k : c.path("options")) assertFalse(Set.of("text", "textarea").contains(k.path("type").asText()), c.toString());
        for (String opt : List.of("\"nuclei\":{\"templates\":\"C:/evil\"}", "\"ysoserial\":{\"argument\":\"calc\"}", "\"ysoserial\":{\"onlyUrldns\":false}", "\"sqlmap\":{\"dbms\":\"x --os-shell\"}")) {
            String check = opt.substring(1, opt.indexOf('"', 1));
            assertTrue(refused(() -> call(o, "run_checks", "{\"endpoint_ids\":[\"" + page + "\"],\"checks\":[\"" + check + "\"],\"options\":{" + opt + "}}")).contains("only be set by the operator"), opt);
        }
        o.allowExternal = false;
        assertTrue(refused(() -> call(o, "run_checks", "{\"endpoint_ids\":[\"" + page + "\"],\"checks\":[\"nuclei\"]}")).contains("switched external tools off"));
        o.cancelled = true;
        assertTrue(refused(() -> call(o, "list_endpoints", "{}")).contains("stopped"));
        assertEquals(1, call(run(), "send_request", "{\"endpoint_id\":\"" + ws + "\"}").path("response").asText().split("alice@lab.test").length - 1);
    }

    @Test
    void checksFuzzingAndReportsFitTogether() throws Exception {
        String ep = id("/graphql", "query userByName"), other = id("/upload", null);
        AiRun r = run();
        JsonNode s = call(r, "run_checks", "{\"endpoint_ids\":[\"" + ep + "\"],\"checks\":[\"sqli\"]}");
        assertEquals("done", s.path("status").asText());
        String ref = s.path("findings").get(0).path("ref").asText();
        JsonNode f = call(r, "smart_fuzz", "{\"endpoint_id\":\"" + ep + "\",\"payloads\":{\"BODY:/query#name\":[\"bob\",\"x' UNION SELECT 7,'ob','ob@x\",\"nobody\"]}}");
        assertEquals(3, f.path("total").asInt(), "own payloads replace the automatic sets");
        JsonNode full = call(r, "get_fuzz_result", Json.write(Json.obj().put("job_id", f.path("job_id").asText()).put("index", 1)));
        assertTrue(f.path("results").toString().contains("7:ob:ob@x"), "a working payload is visible even when nothing looks odd");
        assertTrue(full.path("request").asText().contains("userByName") && full.path("response").asText().startsWith("HTTP/1.1 200"), full.toString());
        ObjectNode rep = Json.obj().put("title", "SQL injection").put("severity", "high").put("endpoint_id", ep).put("evidence", "e").put("detail", "d");
        assertTrue(refused(() -> call(r, "report_finding", Json.write(rep.deepCopy().put("evidence_ref", "req-99")))).contains("does not name an exchange"));
        assertTrue(refused(() -> call(r, "report_finding", Json.write(rep.deepCopy().put("endpoint_id", other).put("evidence_ref", ref)))).contains("different endpoint"));
        call(r, "report_finding", Json.write(rep.deepCopy().put("evidence_ref", ref)));
        call(r, "report_finding", Json.write(rep.deepCopy().put("evidence_ref", ref).put("severity", "critical")));
        assertEquals(1, r.findingsCopy().size(), "reporting again updates the finding");
        assertEquals("critical", r.findingsCopy().get(0).severity);
        assertFalse(r.findingsCopy().get(0).request.isEmpty());
        assertTrue(tools.used(r) > 5);
        assertTrue(call(r, "decode", "{\"value\":\"aGVsbG8gd29ybGQh\"}").path("output").asText().contains("hello world!"));
    }

    @Test
    void theMcpServerOnlyAnswersActiveRuns() throws Exception {
        AiRun r = run();
        McpServer mcp = new McpServer(tools, () -> List.of(r));
        try {
            String url = mcp.url();
            HttpClient c = HttpClient.newHttpClient();
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"));
            assertEquals(401, c.send(b.build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(401, c.send(b.copy().header("Authorization", "Bearer wrong").build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            b.header("Authorization", "Bearer " + r.token);
            assertTrue(c.send(b.build(), HttpResponse.BodyHandlers.ofString()).body().contains("smart_fuzz"));
            assertEquals(403, c.send(b.copy().header("Origin", "http://evil.test").build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(405, c.send(b.copy().GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(202, c.send(b.copy().POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")).build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            assertTrue(c.send(b.copy().POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"nope\"}")).build(), HttpResponse.BodyHandlers.ofString()).body().contains("-32601"));
            r.status = "done";
            assertEquals(401, c.send(b.build(), HttpResponse.BodyHandlers.ofString()).statusCode(), "the token dies with the run");
        } finally {
            mcp.stop();
        }
    }

    private AiRun fakeRun(java.nio.file.Path dir, String model, int maxRequests, int maxMinutes) throws Exception {
        core.settings.update(Json.obj().put("codexPath", com.omniburp.lab.FakeCli.install(dir).toString()));
        core.ai.minuteMs = 1_500;
        AiRun r = core.ai.submit(Json.obj().put("provider", "codex").put("model", model).put("authorized", true).put("maxRequests", maxRequests).put("maxMinutes", maxMinutes));
        for (int i = 0; i < 300 && !r.finished(); i++) Thread.sleep(50);
        return r;
    }

    @Test
    void theTimeLimitStopsTheModel(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        AiRun r = fakeRun(dir, "fake-hang", 100, 1);
        assertEquals("done", r.status);
        assertEquals("time", r.limitReached);
        assertTrue(r.finishedAt - r.startedAt < 10_000);
    }

    @Test
    void theRequestBudgetStopsARunningScan(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        AiRun r = fakeRun(dir, "fake-greedy", 10, 10);
        assertEquals("requests", r.limitReached, r.error);
        assertEquals("done", r.status, r.error);
        assertEquals("scan cancelled", r.summary);
    }

    @Test
    void endpointsSeenLaterAreIncluded() {
        AiRun r = run();
        int n = tools.targets(r).size();
        record("GET", "http://later.test/api/b", true, null);
        assertEquals(n + 1, tools.targets(r).size());
        Endpoint e = core.repo.endpoints().stream().filter(x -> x.host.equals("later.test")).findFirst().orElseThrow();
        core.scopeCheck = u -> !u.contains("later.test");
        assertFalse(tools.targets(r).stream().anyMatch(x -> x.id.equals(e.id)), "a narrowed scope applies at once");
        core.scopeCheck = u -> null;
    }
}
