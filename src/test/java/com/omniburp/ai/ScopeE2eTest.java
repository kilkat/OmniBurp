package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.lab.BountyLab;
import com.omniburp.lab.FakeCli;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Audits of a part of the captured code. */
class ScopeE2eTest {
    @TempDir
    Path dir;
    private BountyLab lab;
    private OmniBurpCore core;
    private SettingsStore store;
    private String base;

    private void open() throws Exception {
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        core.ai.pauseMs = 300;
        String url = core.start(0);
        base = url.substring(0, url.indexOf("/?"));
        lab.browse(core.repo);
        for (int i = 0; i < 200 && core.code.busy(); i++) Thread.sleep(20);
    }

    @BeforeEach
    void setUp() throws Exception {
        lab = new BountyLab();
        store = SettingsStore.file(dir.resolve("data").resolve("settings.json"), dir.resolve("data"));
        String cli = FakeCli.install(dir).toString();
        store.save(Json.write(Json.obj().put("proxyEnabled", false).put("autoDetectProxy", false).put("claudePath", cli).put("codexPath", cli)));
        open();
    }

    @AfterEach
    void tearDown() {
        core.stop();
        lab.close();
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

    private static ObjectNode run(String mode, String provider, String model) {
        return Json.obj().put("mode", mode).put("provider", provider).put("model", model).put("authorized", true).put("lang", "en").put("maxRequests", 200).put("maxMinutes", 2).put("verify", false);
    }

    private String start(ObjectNode b) throws Exception {
        return api("POST", "/api/ai/runs", Json.write(b)).path("id").asText();
    }

    private JsonNode until(String id, String status) throws Exception {
        JsonNode r = null;
        for (int i = 0; i < 400; i++) {
            r = api("GET", "/api/ai/runs/" + id, null);
            if (r.path("status").asText().matches(status)) return r;
            Thread.sleep(50);
        }
        throw new AssertionError("not " + status + ": " + r.toPrettyString());
    }

    private String endpoint(String path) {
        return core.repo.endpoints().stream().filter(e -> e.path.equals(path)).findFirst().orElseThrow().id;
    }

    private static ObjectNode scope(String kind, String... ids) {
        ObjectNode s = Json.obj();
        for (String i : ids) s.withArray(kind).add(i);
        return s;
    }

    private JsonNode preview(ObjectNode scope) throws Exception {
        return api("POST", "/api/code/scope", Json.write(Json.obj().set("scope", scope)));
    }

    private JsonNode audit(ObjectNode scope) throws Exception {
        JsonNode r = until(start(run("audit", "claude", "fake-audit").set("scope", scope)), "done|failed|cancelled");
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        return r;
    }

    private List<String> audited() throws Exception {
        List<String> l = new java.util.ArrayList<>();
        for (JsonNode u : api("GET", "/api/code/audit", null).path("units")) if (u.hasNonNull("verdict")) l.add(u.path("id").asText());
        return l;
    }

    @Test
    void onlyTheCodeOfAnApi() throws Exception {
        ObjectNode s = scope("endpointIds", endpoint("/api/orders"));
        JsonNode p = preview(s);
        assertTrue(p.path("total").asInt() >= 1 && p.path("without").isEmpty(), p.toPrettyString());
        for (JsonNode u : p.path("units")) assertTrue(u.path("file").asText().endsWith("view.js") && u.path("why").asText().equals("calls"), u.toString());
        JsonNode r = audit(s);
        assertEquals(p.path("total").asInt(), r.path("unitsDone").asInt());
        assertEquals("api", r.path("scope").path("kind").asText());
        assertEquals("GET /api/orders", r.path("scope").path("names").get(0).asText());
        assertEquals(p.path("units").findValuesAsText("id"), audited(), "nothing else was read");

        // done already, unless asked for again
        assertTrue(text("POST", "/api/ai/runs", Json.write(run("audit", "claude", "fake-audit").set("scope", s)), 400).contains("audited already"));
        assertEquals(p.path("total").asInt(), preview(s).path("audited").asInt());
        JsonNode again = until(start((ObjectNode) run("audit", "claude", "fake-audit").put("again", true).set("scope", s)), "done|failed");
        assertEquals(p.path("total").asInt(), again.path("unitsDone").asInt());

        assertEquals(1, preview(scope("endpointIds", endpoint("/api/vote"))).path("without").size());
        assertTrue(text("POST", "/api/ai/runs", Json.write(run("audit", "claude", "fake-audit").set("scope", scope("endpointIds", endpoint("/api/vote")))), 400).contains("No captured code"));
    }

    @Test
    void onlyOneFileOrUnit() throws Exception {
        JsonNode units = api("GET", "/api/code/audit", null).path("units"), one = null, admin = null;
        for (JsonNode u : units) {
            if (u.path("file").asText().endsWith("admin.js")) admin = u;
            else one = u;
        }
        JsonNode r = audit(scope("unitIds", one.path("id").asText()));
        assertEquals(List.of(one.path("id").asText()), audited());
        assertEquals("code", r.path("scope").path("kind").asText());

        JsonNode f = audit(scope("fileIds", admin.path("fileId").asText()));
        assertTrue(f.path("scope").path("names").get(0).asText().endsWith("admin.js"));
        assertTrue(f.path("issueIds").size() == 1 && audited().size() == 1 + f.path("unitsDone").asInt(), f.toPrettyString());
        assertTrue(text("POST", "/api/code/scope", "{}", 400).contains("Select"));
    }

    @Test
    void aLimitedAuditStaysLimitedWhenItContinues() throws Exception {
        ObjectNode s = scope("fileIds");
        for (JsonNode u : api("GET", "/api/code/audit", null).path("units")) if (u.path("file").asText().matches(".*(view|admin)\\.js")) s.withArray("fileIds").add(u.path("fileId").asText());
        int total = preview(s).path("total").asInt(), all = api("GET", "/api/code/audit", null).path("total").asInt();
        assertTrue(total > 1 && total < all, total + " of " + all);
        JsonNode r = until(start((ObjectNode) run("audit", "claude", "fake-limit").set("scope", s)), "done|failed|cancelled");
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        assertTrue(r.path("events").toString().contains("Continuing"));
        assertEquals(total, r.path("unitsDone").asInt());
        assertEquals(total, audited().size());
        assertFalse(r.has("unitsLeft"));
    }
}
