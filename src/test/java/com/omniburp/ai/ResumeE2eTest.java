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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Runs that reach the usage limit of the AI account lose nothing and go on, by themselves or on request. */
class ResumeE2eTest {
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

    @Test
    void anAuditGoesOnByItselfWhenTheLimitIsOver() throws Exception {
        String id = start(run("audit", "claude", "fake-limit"));
        JsonNode r = until(id, "done|failed|cancelled");
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        int total = api("GET", "/api/code/audit", null).path("total").asInt();
        assertEquals(total, r.path("unitsDone").asInt(), "every unit once, also the one that was in hand");
        assertEquals(total, r.path("unitsTotal").asInt());
        assertEquals(total, api("GET", "/api/code/audit", null).path("audited").asInt());
        String log = r.path("events").toString();
        assertTrue(log.contains("Paused at the usage limit") && log.contains("Continuing"), log);
        assertFalse(r.has("resumable") || r.has("resumeAt") || r.has("unitsLeft"), r.toString());
        assertTrue(r.path("activeMs").asLong() > 0 && !r.hasNonNull("pausedBy"));
    }

    @Test
    void aPausedAuditSurvivesARestartAndContinuesWithAnotherModel() throws Exception {
        String id = start(run("audit", "claude", "fake-limit-late").put("autoResume", true));
        JsonNode r = until(id, "paused|done|failed");
        assertEquals("paused", r.path("status").asText(), r.toPrettyString());
        assertEquals("usage", r.path("pausedBy").asText());
        assertTrue(r.path("resumable").asBoolean());
        int total = r.path("unitsTotal").asInt();
        assertEquals(total - 1, r.path("unitsLeft").asInt());
        long in = r.path("resumeAt").asLong() - System.currentTimeMillis();
        assertTrue(in > 3_500_000 && in < 3_700_000, "waits for the time the CLI reported, not for the rounded one: " + in);
        assertEquals(0, core.ai.store.running(), "a paused run does not keep a project from being closed");

        assertEquals(0, api("POST", "/api/ai/clear", null).path("deleted").asInt(), "clearing finished runs spares it");
        assertTrue(api("POST", "/api/ai/runs/" + id + "/cancel", null).path("ok").asBoolean());
        assertFalse(until(id, "paused").has("resumeAt"), "does not go on by itself any more");

        core.stop();
        open();
        r = api("GET", "/api/ai/runs/" + id, null);
        assertEquals("paused", r.path("status").asText());
        assertTrue(r.path("resumable").asBoolean() && !r.has("resumeAt"), "waits for the operator after a restart");
        JsonNode c = api("POST", "/api/ai/runs/" + id + "/resume", "{\"provider\":\"codex\",\"model\":\"fake-audit\"}");
        assertEquals(id, c.path("id").asText(), "the same run, not a new one");
        r = until(id, "done|failed|cancelled");
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        assertEquals("codex", r.path("provider").asText());
        assertEquals(total, r.path("unitsDone").asInt());
        assertTrue(r.path("summary").asText().contains("audited " + (total - 1) + " units"), r.path("summary").asText());
        assertEquals(1, core.ai.store.size());
        assertTrue(text("POST", "/api/ai/runs/" + id + "/resume", "{}", 400).contains("complete"));
        text("POST", "/api/ai/runs/nothing/resume", "{}", 400);
    }

    @Test
    void unitsAnotherRunAuditedMeanwhileAreNotRepeated() throws Exception {
        String id = start(run("audit", "claude", "fake-limit-late").put("autoResume", false));
        assertFalse(until(id, "paused").has("resumeAt"));
        until(start(run("audit", "claude", "fake-audit")), "done");
        api("POST", "/api/ai/runs/" + id + "/resume", "{}");
        JsonNode r = until(id, "done|failed");
        assertEquals("done", r.path("status").asText(), r.toPrettyString());
        assertTrue(r.path("events").toString().contains("audited by another run") && r.path("unitsDone").asInt() == 1 && !r.has("resumable"), r.toPrettyString());
        assertEquals("done", api("GET", "/api/ai/runs/" + id, null).path("status").asText());

        // without the code there is nothing to go on with, but the run is kept for when it is captured again
        String other = start(run("audit", "claude", "fake-limit-late").put("autoResume", false).put("again", true));
        until(other, "paused");
        core.code.clear();
        assertTrue(text("POST", "/api/ai/runs/" + other + "/resume", "{}", 400).contains("Nothing is left"));
        assertEquals("paused", api("GET", "/api/ai/runs/" + other, null).path("status").asText(), "refusing changes nothing");
        assertTrue(api("DELETE", "/api/ai/runs/" + id, null).path("ok").asBoolean());
    }

    @Test
    void aTestKeepsItsPlanAndIsToldWhatWasDone() throws Exception {
        // no time given: asked again after a while
        JsonNode r = until(start(run("test", "codex", "fake-limit")), "paused|done|failed");
        assertEquals("paused", r.path("status").asText(), r.toPrettyString());
        long in = r.path("resumeAt").asLong() - System.currentTimeMillis();
        assertTrue(in > 5_000 && in < 9_100, "30 pause units: " + in);
        r = api("POST", "/api/ai/runs/" + r.path("id").asText() + "/resume", "{}");
        assertFalse(r.has("resumeAt"));
        r = until(r.path("id").asText(), "done|failed");
        assertEquals("continued · plan=true · note=true", r.path("summary").asText(), r.toPrettyString());
        assertEquals(2, r.path("plan").size());
    }

    @Test
    void whatNobodyPaysForDoesNotGoOnByItself() throws Exception {
        for (String p : List.of("claude", "codex")) {
            JsonNode r = until(start(run("audit", p, "fake-credits")), "paused|done|failed");
            assertEquals("credits", r.path("pausedBy").asText(), r.toPrettyString());
            assertFalse(r.has("resumeAt"));
        }
    }

    @Test
    void aCliThatWaitsForItsAllowanceIsEnded() throws Exception {
        JsonNode r = until(start(run("test", "claude", "fake-limit-waiting")), "paused|done|failed");
        assertEquals("paused", r.path("status").asText(), r.toPrettyString());
        assertTrue(r.path("resumeAt").asLong() - System.currentTimeMillis() > 3_000_000);
    }

    @Test
    void stoppedAndTimedOutAuditsCanBeContinued() throws Exception {
        String id = start(run("audit", "claude", "fake-hang"));
        until(id, "running");
        for (int i = 0; i < 100 && api("GET", "/api/ai/runs/" + id, null).path("events").isEmpty(); i++) Thread.sleep(50);
        api("POST", "/api/ai/runs/" + id + "/cancel", null);
        JsonNode r = until(id, "cancelled");
        assertTrue(r.path("resumable").asBoolean() && r.path("unitsLeft").asInt() == r.path("unitsTotal").asInt(), r.toPrettyString());
        api("POST", "/api/ai/runs/" + id + "/resume", "{\"model\":\"fake-audit\"}");
        assertEquals(r.path("unitsTotal").asInt(), until(id, "done|failed").path("unitsDone").asInt());

        core.audits.clear("");
        core.ai.minuteMs = 700;
        id = start(run("audit", "claude", "fake-hang").put("maxMinutes", 1));
        r = until(id, "done|failed");
        assertEquals("time", r.path("limitReached").asText(), r.toPrettyString());
        core.ai.minuteMs = 60_000;
        api("POST", "/api/ai/runs/" + id + "/resume", "{\"model\":\"fake-audit\"}");
        r = until(id, "done|failed");
        assertTrue(!r.hasNonNull("limitReached"), "the time limit starts anew: " + r.toPrettyString());
        assertEquals(r.path("unitsTotal").asInt(), r.path("unitsDone").asInt());
    }

    @Test
    void theWatcherWaitsInsteadOfTryingAgainAndAgain() throws Exception {
        for (String f : List.of("tickMs", "quietMs")) {
            var x = AiWatcher.class.getDeclaredField(f);
            x.setAccessible(true);
            x.setLong(core.ai.watcher(), 100);
        }
        api("POST", "/api/ai/watcher", Json.write(run("audit", "claude", "fake-limit-late").put("on", true).put("audit", true)));
        for (int i = 0; i < 200 && !api("GET", "/api/ai/watcher", null).has("waitsUntil"); i++) Thread.sleep(50);
        JsonNode w = api("GET", "/api/ai/watcher", null);
        assertTrue(w.path("on").asBoolean() && w.has("waitsUntil"), w.toString());
        Thread.sleep(600);
        assertEquals(1, core.ai.store.size());
        assertFalse(api("POST", "/api/ai/watcher", "{\"on\":false}").has("waitsUntil"));
        assertFalse(api("GET", "/api/ai/runs", null).get(0).has("resumeAt"), "switched off means off");
        core.ai.store.clear();

        // a limit that does not end by itself switches it off after three attempts
        core.audits.clear("");
        api("POST", "/api/ai/watcher", Json.write(run("audit", "claude", "fake-credits").put("on", true).put("audit", true)));
        for (int i = 0; i < 400 && api("GET", "/api/ai/watcher", null).path("on").asBoolean(); i++) Thread.sleep(50);
        w = api("GET", "/api/ai/watcher", null);
        assertFalse(w.path("on").asBoolean(), w.toString());
        assertNotEquals("", w.path("error").asText());
    }
}
