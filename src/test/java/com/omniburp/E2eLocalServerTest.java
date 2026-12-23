package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.model.Header;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.RawResponse;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Boots the real dashboard server against a local vulnerable target and exercises the REST API. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class E2eLocalServerTest {
    private TestTarget target;
    private OmniBurpCore core;
    private String base;
    private String token;
    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeAll
    void setUp() throws Exception {
        target = new TestTarget();
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        core.start(0);
        base = "http://127.0.0.1:" + core.server.port();
        token = core.server.token();
        // alice browses: page then APIs; bob and an admin too
        capture("GET", "/app/home", "session=alice", null, true);
        capture("GET", "/api/users/1", "session=alice", target.base() + "/app/home", false);
        capture("GET", "/api/private", "session=alice", target.base() + "/app/home", false);
        capture("GET", "/api/users/2", "session=bob", target.base() + "/app/home", false);
        capture("GET", "/api/admin/stats", "session=admin", target.base() + "/admin", false);
        capture("GET", "/api/items?id=1", "session=alice", target.base() + "/app/home", false);
    }

    @AfterAll
    void tearDown() {
        core.stop();
        target.close();
    }

    private void capture(String method, String path, String cookie, String referer, boolean page) throws Exception {
        ObservedExchange ex = ObservedExchange.of(method, target.base() + path, 0, null);
        if (cookie != null) ex.header("Cookie", cookie);
        if (referer != null) ex.header("Referer", referer);
        ex.header(page ? "Sec-Fetch-Dest" : "Accept", page ? "document" : "application/json");
        RawResponse r = new JdkHttpSender().send(new com.omniburp.net.HttpSender.Target("127.0.0.1", target.port(), false), ex.rawRequest());
        ex.status = r.status;
        ex.responseBody = r.body;
        ex.responseHeaders = new ArrayList<>(page ? List.of(new Header("Content-Type", "text/html")) : r.headers);
        core.repo.record(ex);
    }

    private HttpResponse<String> call(String method, String path, String body, Map<String, String> headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path));
        headers.forEach(b::header);
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (body != null) b.header("Content-Type", "application/json");
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode api(String method, String path, String body) throws Exception {
        HttpResponse<String> r = call(method, path, body, Map.of("X-OmniBurp-Token", token));
        assertEquals(200, r.statusCode(), method + " " + path + " -> " + r.body());
        return Json.tree(r.body());
    }

    private String endpointId(String path) throws Exception {
        for (JsonNode e : api("GET", "/api/endpoints", null).path("items")) {
            if (e.path("path").asText().equals(path)) return e.path("id").asText();
        }
        throw new AssertionError("endpoint not found: " + path);
    }

    @Test
    void rejectsMissingTokenAndForeignHost() throws Exception {
        assertEquals(401, call("GET", "/api/stats", null, Map.of()).statusCode());
        assertEquals(401, call("GET", "/api/stats", null, Map.of("X-OmniBurp-Token", "nope")).statusCode());
        assertEquals(200, call("GET", "/api/stats?t=" + token, null, Map.of()).statusCode());
        // DNS-rebinding style request with a foreign Host header
        try (var s = new java.net.Socket("127.0.0.1", core.server.port())) {
            s.getOutputStream().write(("GET /api/stats?t=" + token + " HTTP/1.1\r\nHost: evil.example:" + core.server.port() + "\r\nConnection: close\r\n\r\n").getBytes());
            String resp = new String(s.getInputStream().readAllBytes());
            assertTrue(resp.startsWith("HTTP/1.1 403"), resp);
        }
    }

    @Test
    void servesDashboardAssets() throws Exception {
        HttpResponse<String> idx = call("GET", "/", null, Map.of());
        assertEquals(200, idx.statusCode());
        assertTrue(idx.body().contains("OmniBurp"));
        assertTrue(idx.headers().firstValue("Content-Security-Policy").orElse("").contains("script-src 'self'"));
        for (String p : List.of("/app.js", "/boot.js", "/app.css", "/vendor/bootstrap.min.css", "/vendor/cytoscape.min.js",
                "/vendor/chart.umd.min.js", "/views/overview.js", "/views/projects.js", "/views/endpoints.js", "/views/fuzzer.js", "/views/scanner.js", "/views/ai.js", "/views/code.js",
                "/views/jwt.js", "/views/decoder.js", "/views/flow.js", "/views/settings.js", "/views/export.js", "/views/report.js")) {
            assertEquals(200, call("GET", p, null, Map.of()).statusCode(), p);
        }
        assertEquals(400, call("GET", "/views/..%2f..%2fapp.js", null, Map.of()).statusCode(), "path traversal rejected");
        assertEquals(404, call("GET", "/nope.js", null, Map.of()).statusCode());
    }

    @Test
    void collectsEndpointsWithDetail() throws Exception {
        JsonNode stats = api("GET", "/api/stats", null);
        assertEquals(4, stats.path("endpoints").asInt(), "users/1 and users/2 merge into one template");
        assertEquals(1, stats.path("pages").asInt());
        String id = endpointId("/api/users/{userId}");
        JsonNode e = api("GET", "/api/endpoints/" + id, null);
        assertEquals(2, e.path("hits").asInt());
        assertTrue(e.path("flags").toString().contains("idor-candidate"));
        assertEquals(2, e.path("samples").size());
        JsonNode pts = api("GET", "/api/endpoints/" + id + "/insertion-points", null);
        assertTrue(pts.toString().contains("PATH:userId"));
        JsonNode prev = api("POST", "/api/endpoints/" + id + "/preview", "{\"points\":[\"PATH:userId\"]}");
        assertTrue(prev.path("template").asText().startsWith("GET /api/users/${fuzz} HTTP/1.1"));
    }

    @Test
    void exportsOpenApi() throws Exception {
        HttpResponse<String> y = call("GET", "/api/openapi.yaml?download=1&t=" + token, null, Map.of());
        assertEquals(200, y.statusCode());
        assertTrue(y.headers().firstValue("Content-Disposition").orElse("").contains("openapi.yaml"));
        assertTrue(y.body().contains("/api/users/{userId}:"));
        JsonNode j = api("GET", "/api/openapi.json", null);
        assertEquals("3.0.3", j.path("openapi").asText());
    }

    @Test
    void settingsRoundTripAndValidation() throws Exception {
        JsonNode s = api("POST", "/api/settings", "{\"threads\":7,\"ffufPath\":\"\"}");
        assertEquals(7, s.path("threads").asInt());
        assertFalse(s.path("proxyEnabled").asBoolean());
        assertEquals(400, call("POST", "/api/settings", "{\"proxyPort\":70000}", Map.of("X-OmniBurp-Token", token)).statusCode());
        assertEquals(7, api("GET", "/api/fuzz/settings", null).path("threads").asInt());
        assertTrue(api("GET", "/api/settings/tools", null).has("ffuf"));
    }

    @Test
    void idorCheckFindsLateralAndEscalation() throws Exception {
        api("POST", "/api/rbac/sessions", "{\"name\":\"bob\",\"privilege\":1,\"headersText\":\"Cookie: session=bob\"}");
        String users = endpointId("/api/users/{userId}");
        String admin = endpointId("/api/admin/stats");
        JsonNode done = scan("[\"" + users + "\"]", "idor", "{\"owner\":\"original\",\"ownerPrivilege\":\"1\",\"swapIds\":true}");
        List<String> titles = new ArrayList<>();
        for (JsonNode f : done.path("items")) titles.add(f.path("severity").asText() + " " + f.path("title").asText());
        assertTrue(titles.contains("medium IDOR: bob gets the owner's response"), titles.toString());
        assertTrue(titles.contains("high IDOR: another user's resource returned"), titles.toString());
        assertTrue(titles.stream().noneMatch(t -> t.contains("anonymous")), "anonymous is denied: " + titles);

        JsonNode done2 = scan("[\"" + admin + "\"]", "idor", "{\"owner\":\"original\",\"ownerPrivilege\":\"2\",\"swapIds\":false}");
        assertTrue(done2.path("items").toString().contains("Privilege escalation: anonymous gets the owner's response"), done2.toString());
    }

    private JsonNode scan(String endpointIds, String check, String options) throws Exception {
        JsonNode job = api("POST", "/api/scan/jobs", "{\"endpointIds\":" + endpointIds + ",\"checks\":[\"" + check + "\"],\"options\":{\"" + check + "\":" + options + "}}");
        for (int i = 0; i < 300; i++) {
            JsonNode j = api("GET", "/api/scan/jobs/" + job.path("id").asText(), null);
            String st = j.path("status").asText();
            if (!st.equals("running") && !st.equals("queued")) {
                assertEquals("done", st, j.toString());
                return j;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("scan did not finish");
    }

    @Test
    void buildsFlowGraph() throws Exception {
        JsonNode g = api("GET", "/api/flow/graph", null);
        boolean pageToApi = false, hostNode = false;
        for (JsonNode e : g.path("edges")) if (e.path("data").path("kind").asText().equals("referer")) pageToApi = true;
        for (JsonNode n : g.path("nodes")) if (n.path("data").path("kind").asText().equals("page")) hostNode = true;
        assertTrue(pageToApi && hostNode, g.toString());
        String users = endpointId("/api/users/{userId}");
        JsonNode ego = api("GET", "/api/flow/graph?endpointId=" + users + "&depth=1", null);
        assertTrue(ego.path("nodes").size() >= 2 && ego.path("nodes").size() < g.path("nodes").size() + 1);
    }

    @Test
    void scannerCatalogAndValidation() throws Exception {
        JsonNode cat = api("GET", "/api/scan/checks", null);
        List<String> ids = new ArrayList<>();
        for (JsonNode c : cat) {
            ids.add(c.path("id").asText());
            assertFalse(c.path("category").asText().isBlank());
            assertTrue(c.has("options") && c.has("available"));
            assertEquals(c.path("id").asText().equals("race"), c.path("optIn").asBoolean(), "only checks that repeat real actions are left out of the presets");
        }
        assertEquals(List.of("idor", "jwt", "access-bypass", "cors", "sqli", "sqlmap", "ssti", "sstimap", "proto-pollution", "oob", "deserialization", "ysoserial", "race", "hidden-params", "framework", "nuclei"), ids);
        String items = endpointId("/api/items");
        JsonNode app = api("POST", "/api/scan/applicability", "{\"endpointIds\":[\"" + items + "\"]}");
        assertEquals(1, app.path("sqli").asInt(), app.toString());
        assertEquals(0, app.path("jwt").asInt(), "no JWT in the captured request: " + app);
        Map<String, String> h = Map.of("X-OmniBurp-Token", token);
        assertEquals(400, call("POST", "/api/scan/jobs", "{\"endpointIds\":[],\"checks\":[\"sqli\"]}", h).statusCode());
        assertEquals(400, call("POST", "/api/scan/jobs", "{\"endpointIds\":[\"" + items + "\"],\"checks\":[\"nope\"]}", h).statusCode());
        assertEquals(404, call("GET", "/api/scan/jobs/nope", null, h).statusCode());
    }

    @Test
    void payloadPreviewAndWordlists() throws Exception {
        JsonNode wl = api("GET", "/api/fuzz/wordlists", null);
        assertEquals(3, wl.size());
        JsonNode p = api("POST", "/api/payloads/preview", "{\"type\":\"EXPRESSION\",\"expression\":\"range(1,10)\"}");
        assertEquals(10, p.path("count").asInt());
        assertEquals(400, call("POST", "/api/payloads/preview", "{\"type\":\"BRUTE\",\"charset\":\"abcdefghij\",\"minLength\":1,\"maxLength\":9}",
                Map.of("X-OmniBurp-Token", token)).statusCode());
    }
}
