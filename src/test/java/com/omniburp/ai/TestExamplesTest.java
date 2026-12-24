package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.AuditStore;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests written out as packets. */
class TestExamplesTest {
    private static final String SITE = "http://shop.test:8080";
    private OmniBurpCore core;

    @BeforeEach
    void setUp() throws Exception {
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        record("GET", "/api/orders/17?view=full", "Cookie: sid=s3cr3t-abcdef-0123456789\r\nIf-None-Match: \"x\"\r\nUser-Agent: Mozilla/5.0", "");
        record("POST", "/api/login", "Cookie: sid=s3cr3t-abcdef-0123456789", "{\"user\":\"kim\",\"password\":\"hunter2-9Zx\",\"next\":\"/home\"}");
    }

    @AfterEach
    void tearDown() {
        core.stop();
    }

    private void record(String method, String path, String headers, String body) {
        ObservedExchange x = ObservedExchange.of(method, SITE + path, 200, "application/json");
        for (String h : headers.split("\r\n")) x.header(h.substring(0, h.indexOf(':')), h.substring(h.indexOf(':') + 2));
        if (!body.isEmpty()) x.body("application/json", body);
        x.responseBody = "{\"ok\":true}";
        x.inScope = true;
        assertTrue(core.repo.record(x));
    }

    private static AuditStore.Issue issue(String route, String payload, String example) {
        AuditStore.Issue i = new AuditStore.Issue();
        i.title = "t";
        i.severity = "high";
        i.site = SITE;
        i.route = route;
        i.payload = payload;
        i.example = example == null ? null : TestExamples.clean(Json.tree(example));
        return i;
    }

    private static String raw(JsonNode view, int i) {
        return view.path("requests").get(i).path("raw").asText();
    }

    @Test
    void whatAModelGivesIsCheckedAndBroughtIntoShape() {
        assertTrue(assertThrows(IllegalArgumentException.class, () -> TestExamples.clean(Json.tree("null"))).getMessage().contains("'example'"));
        assertThrows(IllegalArgumentException.class, () -> TestExamples.clean(Json.tree("{\"kind\":\"http\",\"requests\":[]}")));
        assertThrows(IllegalArgumentException.class, () -> TestExamples.clean(Json.tree("{\"kind\":\"browser\"}")));
        assertThrows(IllegalArgumentException.class, () -> TestExamples.clean(Json.tree("{\"requests\":[{\"method\":\"GET / HTTP/1.1\",\"path\":\"/\"}]}")));
        assertEquals("/a?q=%27%20OR%201=1%22%3Cx%3E&n=%ED%95%9C&id={id}", TestExamples.target("https://x.test/a?q=%27 OR 1=1\"<x>&n=\uD55C&id={id}#frag").replace("'", "%27"));
        assertEquals("/%7B%7B7*7%7D%7D%0D%0AX:1", TestExamples.target("{{7*7}}\r\nX:1"));
        ObjectNode o = TestExamples.clean(Json.tree("{\"requests\":[{\"method\":\"post\",\"path\":\"/x\",\"headers\":{\"Bad Name\":\"1\",\"Content-Length\":\"5\",\"Authorization\":\"Bearer <secret-2>\",\"X-A\":\"1\\r\\nY: 2\"},\"body\":{\"a\":1}}],\"expected\":\"e\"}"));
        assertEquals("http", o.path("kind").asText(), "guessed from the content");
        assertEquals("{\"X-A\":\"1 Y: 2\"}", Json.write(o.path("requests").get(0).path("headers")));
        assertEquals("POST {\"a\":1}", o.path("requests").get(0).path("method").asText() + " " + o.path("requests").get(0).path("body").asText());
    }

    @Test
    void packetsAreBuiltOnTheCapturedRequest() {
        JsonNode v = core.examples.view(issue("", "", "{\"requests\":[{\"method\":\"GET\",\"path\":\"/api/orders/{orderId}?view=full\"},{\"method\":\"GET\",\"path\":\"/api/orders/18?view=full\",\"headers\":{\"Cookie\":\"\"}}],\"expected\":\"e\"}"));
        assertTrue(raw(v, 0).startsWith("GET /api/orders/17?view=full HTTP/1.1\r\n") || raw(v, 0).startsWith("GET /api/orders/1?view=full HTTP/1.1\r\n"), raw(v, 0));
        assertTrue(raw(v, 0).contains("sid=s3cr3t-abcdef-0123456789") && raw(v, 0).contains("User-Agent: Mozilla") && !raw(v, 0).contains("If-None-Match"), raw(v, 0));
        assertFalse(raw(v, 1).contains("Cookie"), "an empty value removes the header");
        assertTrue(v.path("requests").get(1).path("captured").asBoolean() && !v.path("requests").get(1).path("incomplete").asBoolean());

        core.settings.update(Json.obj().put("programHeaders", "X-Bug-Bounty: tester-1"));
        assertTrue(raw(core.examples.view(issue("", "", "{\"requests\":[{\"method\":\"GET\",\"path\":\"/api/orders/18\"}],\"expected\":\"e\"}")), 0).contains("X-Bug-Bounty: tester-1"), "what the program asks for is part of the packet");

        // values the model only saw as placeholders come back, the length is right
        v = core.examples.view(issue("", "", "{\"requests\":[{\"method\":\"POST\",\"path\":\"/api/login\",\"body\":\"{\\\"user\\\":\\\"kim\\\",\\\"password\\\":\\\"<secret-3>\\\",\\\"next\\\":\\\"//evil.test\\\"}\"}],\"expected\":\"e\"}"));
        String body = "{\"user\":\"kim\",\"password\":\"hunter2-9Zx\",\"next\":\"//evil.test\"}";
        assertTrue(raw(v, 0).endsWith("\r\n\r\n" + body) && raw(v, 0).contains("Content-Length: " + body.length()), raw(v, 0));

        // a route nobody called yet borrows the session of the site
        v = core.examples.view(issue("", "", "{\"requests\":[{\"method\":\"PUT\",\"path\":\"/api/admin\",\"body\":\"a=1&b=2\"}],\"expected\":\"e\"}"));
        assertTrue(raw(v, 0).startsWith("PUT /api/admin HTTP/1.1\r\n") && raw(v, 0).contains("sid=s3cr3t") && raw(v, 0).endsWith("\r\n\r\na=1&b=2"), raw(v, 0));
    }

    @Test
    void reportsHideCredentials() {
        AuditStore.Issue i = issue("", "", "{\"requests\":[{\"method\":\"POST\",\"path\":\"/api/login\",\"body\":\"{\\\"password\\\":\\\"<secret-3>\\\"}\"}],\"expected\":\"e\"}");
        String s = Json.write(core.examples.masked(i, new Redactor(true)));
        assertFalse(s.contains("s3cr3t") || s.contains("hunter2"), s);
        assertTrue(s.contains("<secret-1>"), s);
    }

    @Test
    void olderIssuesGetTheirPayloadPlaced() {
        JsonNode v = core.examples.view(issue("GET /api/orders/{id}", "view=<script>", null));
        assertEquals(2, v.path("requests").size(), v.toPrettyString());
        assertTrue(v.path("derived").asBoolean());
        assertTrue(raw(v, 1).startsWith("GET /api/orders/17?view=%3Cscript%3E HTTP/1.1"), raw(v, 1));
        assertEquals("browser", core.examples.view(issue("", "#name=x", null)).path("kind").asText());
        assertEquals(SITE + "/#name=x", core.examples.view(issue("", "#name=x", null)).path("url").asText());
        assertNull(core.examples.view(issue("", "", null)), "nothing to go by");
    }

    @Test
    void localSourceWithoutTrafficNamesNoHost() {
        AuditStore.Issue i = issue("", "", "{\"requests\":[{\"method\":\"GET\",\"path\":\"/x\"}],\"expected\":\"e\"}");
        i.site = "local source";
        assertTrue(raw(core.examples.view(i), 0).contains("Host: shop.test:8080"), "the only site there is");
        core.repo.clear();
        JsonNode v = core.examples.view(i);
        assertTrue(raw(v, 0).contains("Host: TARGET") && v.path("requests").get(0).path("incomplete").asBoolean(), v.toPrettyString());
        assertThrows(IllegalStateException.class, () -> core.examples.toRepeater(i, 0));
    }
}
