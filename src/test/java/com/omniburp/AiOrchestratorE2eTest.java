package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.lab.FakeCli;
import com.omniburp.lab.ProtocolCrawler;
import com.omniburp.lab.ProtocolLab;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** AI runs from the dashboard API through a real child process and the MCP server to findings, for both providers. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Execution(ExecutionMode.CONCURRENT)
class AiOrchestratorE2eTest {
    @TempDir
    static Path dir;
    private ProtocolLab lab;
    private OmniBurpCore core;
    private String base;

    @BeforeAll
    void setUp() throws Exception {
        lab = new ProtocolLab();
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        new ProtocolCrawler(core.repo, lab).crawl();
        String url = core.start(0);
        base = url.substring(0, url.indexOf("/?"));
        String cli = FakeCli.install(dir).toString();
        api("POST", "/api/settings", Json.write(Json.obj().put("claudePath", cli).put("codexPath", cli)), 200);
    }

    @AfterAll
    void tearDown() {
        core.stop();
        lab.close();
    }

    private JsonNode api(String method, String path, String body, int expect) throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + path)).header("X-OmniBurp-Token", core.server.token())
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(expect, r.statusCode(), r.body());
        return Json.tree(r.body());
    }

    private static ObjectNode request(String provider, String model) {
        return Json.obj().put("provider", provider).put("model", model).put("authorized", true).put("lang", "ko").put("maxRequests", 500).put("maxMinutes", 2);
    }

    private JsonNode finish(JsonNode run) throws Exception {
        String id = run.path("id").asText();
        for (int i = 0; i < 600; i++) {
            JsonNode r = api("GET", "/api/ai/runs/" + id, null, 200);
            if (!r.path("status").asText().matches("queued|running")) return r;
            Thread.sleep(100);
        }
        throw new AssertionError("still running");
    }

    private JsonNode attack(String provider, ObjectNode req) throws Exception {
        JsonNode r = finish(api("POST", "/api/ai/runs", Json.write(req), 200));
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        assertEquals(1, r.path("findings").size());
        JsonNode f = r.path("findings").get(0);
        assertEquals("all rows returned", f.path("evidence").asText());
        JsonNode full = api("GET", "/api/ai/runs/" + r.path("id").asText() + "/findings/" + f.path("id").asText(), null, 200);
        assertTrue(full.path("request").asText().contains("Cookie: session=alice"), "the stored evidence is the real exchange");
        assertTrue(full.path("response").asText().contains("carol"));
        assertEquals(2, r.path("plan").size());
        assertEquals("done", r.path("plan").get(0).path("status").asText());
        assertEquals(1000, r.path("usage").path("inputTokens").asInt());
        assertTrue(r.path("summary").asText().contains("ko=true"));
        List<String> tools = r.path("events").findValuesAsText("tool");
        assertEquals(List.of("list_endpoints", "get_endpoint", "smart_fuzz", "send_request", "report_finding"), tools);
        assertFalse(r.toString().contains("alice\\r"), "timeline shows masked credentials only");
        for (JsonNode e : r.path("events")) if (e.path("type").asText().equals("tool")) assertEquals("done", e.path("status").asText());
        return r;
    }

    @Test
    void claudeDrivesTheTools() throws Exception {
        JsonNode r = attack("claude", request("claude", "fake-attack").put("effort", "high"));
        assertTrue(r.path("command").asText().contains("--model fake-attack"));
        assertEquals(0.12, r.path("usage").path("costUsd").asDouble());
    }

    @Test
    void codexDrivesTheToolsWithADaybreakProgram() throws Exception {
        JsonNode r = attack("codex", request("codex", "fake-attack").put("program", "daybreak_blue"));
        assertTrue(r.path("summary").asText().contains("program=daybreak_blue"));
    }

    @Test
    void providersReportVersionSignInAndModels() throws Exception {
        JsonNode l = api("GET", "/api/ai/providers?refresh=1", null, 200);
        assertEquals(2, l.size());
        for (JsonNode p : l) {
            assertTrue(p.path("installed").asBoolean());
            assertTrue(p.path("signedIn").asBoolean());
            assertEquals("plan", p.path("billing").asText(), "runs draw on the subscription");
            assertEquals("9.9.9 (fake)", p.path("version").asText());
        }
        assertFalse(l.toString().contains("someone@example.test"), "account details stay out of the dashboard");
        assertTrue(l.get(0).path("models").findValuesAsText("id").containsAll(List.of("claude-opus-5-6", "claude-mythos-5-2")));
        for (JsonNode p : l) assertFalse(p.path("models").get(0).path("restricted").asBoolean(), "the first choice works with any account");
    }

    /** An account without CVP or Daybreak: whatever it picks, the run goes on with a model it can use. */
    @Test
    void unavailableModelsAndProgramsAreReplaced() throws Exception {
        JsonNode r = attack("codex", request("codex", "fake-no-program").put("program", "daybreak_blue"));
        assertEquals("fake-no-program", r.path("model").asText(), "only the program is dropped");
        assertEquals("standard", r.path("program").asText());
        assertEquals("daybreak_blue", r.path("requestedProgram").asText());
        assertTrue(r.path("events").toString().contains("Daybreak isn't available"), "the reason is on the timeline");

        r = attack("claude", request("claude", "fake-no-access"));
        assertEquals("claude-opus-5-6", r.path("model").asText());
        assertEquals("fake-no-access", r.path("requestedModel").asText());

        JsonNode refused = finish(api("POST", "/api/ai/runs", Json.write(request("claude", "fake-refused")), 200));
        assertEquals("failed", refused.path("status").asText(), "a refusal is explained, not worked around");
        assertEquals("fake-refused", refused.path("model").asText());
        assertTrue(refused.path("error").asText().contains("Cyber Verification Program"), refused.path("error").asText());
    }

    @Test
    void problemsAreExplained() throws Exception {
        JsonNode out = finish(api("POST", "/api/ai/runs", Json.write(request("claude", "fake-signed-out")), 200));
        assertEquals("failed", out.path("status").asText());
        assertTrue(out.path("error").asText().contains("auth login"), out.path("error").asText());
        JsonNode idle = finish(api("POST", "/api/ai/runs", Json.write(request("codex", "fake-idle")), 200));
        assertEquals("done", idle.path("status").asText());
        assertTrue(idle.path("events").toString().contains("without using any tool"));
        assertTrue(idle.path("summary").asText().contains("cannot help"));
    }

    @Test
    void runsCanBeCancelledAndNeedAuthorization() throws Exception {
        JsonNode r = api("POST", "/api/ai/runs", Json.write(request("codex", "fake-hang")), 200);
        String id = r.path("id").asText();
        for (int i = 0; i < 200 && !api("GET", "/api/ai/runs/" + id, null, 200).path("events").toString().contains("thinking"); i++) Thread.sleep(100);
        api("POST", "/api/ai/runs/" + id + "/cancel", "{}", 200);
        assertEquals("cancelled", finish(r).path("status").asText());

        api("POST", "/api/ai/runs", Json.write(request("claude", "fake-attack").put("authorized", false)), 400);
        api("POST", "/api/ai/runs", Json.write(request("claude", "--dangerous")), 400);
        api("POST", "/api/ai/runs", Json.write(request("codex", "x").put("program", "nope")), 400);
        ObjectNode none = request("claude", "fake-attack");
        none.putArray("endpointIds").add("gone");
        api("POST", "/api/ai/runs", Json.write(none), 400);
    }
}
