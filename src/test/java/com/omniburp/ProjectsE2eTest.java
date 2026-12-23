package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.lab.FakeCli;
import com.omniburp.lab.ProtocolCrawler;
import com.omniburp.lab.ProtocolLab;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Real scans, fuzzing jobs and AI runs over the dashboard API, across a restart and in separate projects. */
class ProjectsE2eTest {
    @TempDir
    static Path dir;
    private OmniBurpCore core;
    private String base;

    private void open(SettingsStore store) throws Exception {
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        String url = core.start(0);
        base = url.substring(0, url.indexOf("/?"));
    }

    private JsonNode api(String method, String path, Object body, int expect) throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + path)).header("X-OmniBurp-Token", core.server.token())
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(Json.write(body))).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(expect, r.statusCode(), r.body());
        return Json.tree(r.body());
    }

    private JsonNode get(String path) throws Exception {
        return api("GET", path, null, 200);
    }

    private JsonNode until(String path) throws Exception {
        for (int i = 0; i < 600; i++) {
            JsonNode r = get(path);
            if (!r.path("status").asText().matches("queued|running")) return r;
            Thread.sleep(50);
        }
        throw new AssertionError(path + " is still running");
    }

    /** The time is taken from the clock while something runs, and the order of keys is not kept. */
    private static JsonNode plain(JsonNode n) {
        return Json.tree(n.toString());
    }

    private String code() {
        return core.code.files(x -> true).stream().map(x -> x.name + " " + x.text().hashCode() + " " + x.inScope + " " + x.ts + " " + core.code.hits(y -> y == x, null, null)).sorted().toList().toString();
    }

    @Test
    void everyKindOfResultSurvivesARestart() throws Exception {
        SettingsStore store = SettingsStore.file(dir.resolve("settings.json"), dir.resolve("data"));
        String cli = FakeCli.install(dir).toString();
        store.save(Json.write(Json.obj().put("proxyEnabled", false).put("autoDetectProxy", false).put("claudePath", cli).put("codexPath", cli)));
        try (ProtocolLab lab = new ProtocolLab()) {
            open(store);
            new ProtocolCrawler(core.repo, lab).crawl();
            var js = com.omniburp.collect.ObservedExchange.of("GET", lab.base() + "/static/main.js", 200, "document.getElementById('x').innerHTML = location.hash;\n");
            js.responseHeaders = List.of(new com.omniburp.model.Header("Content-Type", "application/javascript"));
            js.inScope = true;
            core.repo.record(js);
            String search = core.repo.endpoints().stream().filter(e -> e.path.equals("/search.jsp")).findFirst().orElseThrow().id;

            ObjectNode scan = Json.obj();
            scan.putArray("endpointIds").add(search);
            scan.putArray("checks").add("cors").add("ssti");
            String s = "/api/scan/jobs/" + api("POST", "/api/scan/jobs", scan, 200).path("id").asText();
            ObjectNode fuzz = Json.obj();
            fuzz.putArray("endpointIds").add(search);
            fuzz.putArray("points").add("QUERY:q");
            fuzz.putObject("payload").put("type", "SMART");
            String f = "/api/fuzz/jobs/" + api("POST", "/api/fuzz/jobs", fuzz, 200).path("jobs").get(0).path("id").asText();
            ObjectNode run = Json.obj().put("provider", "claude").put("model", "fake-attack").put("authorized", true).put("lang", "ko").put("maxRequests", 500).put("maxMinutes", 2);
            String a = "/api/ai/runs/" + api("POST", "/api/ai/runs", run, 200).path("id").asText();
            api("POST", "/api/rbac/sessions", Json.obj().put("name", "bob").put("headersText", "Cookie: session=bob"), 200);
            assertEquals("done", until(s).path("status").asText());
            assertEquals("done", until(f).path("status").asText());
            assertEquals("done", until(a).path("status").asText());
            for (int i = 0; i < 200 && core.projects.list().path("running").asInt() > 0; i++) Thread.sleep(20);

            String exchange = f + "/results/2", finding = a + "/findings/" + get(a).path("findings").get(0).path("id").asText();
            List<String> pages = List.of(s, f + "?all=1", f + "/analysis", exchange, a, finding, "/api/ai/runs", "/api/scan/jobs", "/api/fuzz/jobs", "/api/rbac/sessions", "/api/endpoints/" + search, "/api/jwt/tokens", "/api/flow/graph");
            List<JsonNode> before = new java.util.ArrayList<>();
            for (String p : pages) before.add(plain(get(p)));
            assertTrue(get(exchange).path("response").asText().startsWith("HTTP/"), get(exchange).toString());
            List<String> report = get("/api/report").path("findings").findValuesAsText("key");
            assertFalse(report.isEmpty());
            // a result of an analysis engine belongs to the code and is kept with it
            assertEquals(1, api("POST", "/api/code/sast/import", Json.obj().put("sarif", "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Semgrep\"}},\"results\":[{\"ruleId\":\"r1\",\"level\":\"error\",\"message\":{\"text\":\"Imported\"},"
                    + "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"static/main.js\"},\"region\":{\"startLine\":1,\"startColumn\":1,\"endColumn\":4}}}]}]}]}"), 200).path("results").asInt());
            String code = code();
            assertTrue(code.contains("Imported"), code);
            String project = get("/api/stats").path("project").path("id").asText();
            Path folder = Path.of(get("/api/projects/" + project).path("path").asText());
            try (Stream<Path> l = Files.list(folder.resolve("fuzz"))) {
                assertTrue(l.anyMatch(x -> x.toString().endsWith(".zip")), "exchanges are in one archive");
            }

            core.stop();
            open(store);
            assertEquals(project, get("/api/stats").path("project").path("id").asText());
            for (int i = 0; i < pages.size(); i++) assertEquals(before.get(i), plain(get(pages.get(i))), pages.get(i));
            assertEquals(report, get("/api/report").path("findings").findValuesAsText("key"));
            for (int i = 0; i < 200 && core.code.busy(); i++) Thread.sleep(20);
            assertEquals(code, code());

            // another assessment starts empty, and its report knows nothing of the first
            JsonNode l = api("POST", "/api/projects", Json.obj().put("name", "두 번째 점검"), 200);
            assertEquals(2, l.path("items").size());
            assertEquals("두 번째 점검", get("/api/report").path("project").asText());
            for (String p : List.of("/api/ai/runs", "/api/scan/jobs", "/api/fuzz/jobs")) assertEquals(0, get(p).size());
            assertEquals(0, get("/api/endpoints").path("items").size());
            assertEquals(1, get("/api/rbac/sessions").size(), "cookies of one customer are not used on another");
            assertEquals(0, get("/api/report").path("findings").size());
            api("GET", s, null, 404);

            api("POST", "/api/projects/" + project + "/open", Json.obj(), 200);
            assertEquals(before.get(1), plain(get(pages.get(1))));
            assertTrue(api("DELETE", f, null, 200).path("ok").asBoolean());
            api("GET", f, null, 404);
            try (Stream<Path> files = Files.list(folder.resolve("fuzz"))) {
                assertTrue(files.noneMatch(x -> f.endsWith(x.getFileName().toString().replaceFirst("\\..*", ""))), "with its archive");
            }
            assertTrue(api("POST", "/api/scan/jobs/clear", Json.obj(), 200).path("deleted").asInt() >= 1);
            api("DELETE", "/api/projects/" + project, null, 200);
            assertFalse(Files.exists(folder));
            api("DELETE", "/api/projects/" + project, null, 400);
        } finally {
            core.stop();
        }
    }
}
