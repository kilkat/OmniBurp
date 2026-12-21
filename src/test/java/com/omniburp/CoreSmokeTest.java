package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.collect.PathTemplater;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.fuzz.MatchRules;
import com.omniburp.fuzz.PayloadGenerator;
import com.omniburp.fuzz.PayloadSpec;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.openapi.OpenApiExporter;
import com.omniburp.settings.BurpProxyDetector;
import com.omniburp.scan.checks.SstimapCheck;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CoreSmokeTest {

    @Test
    void templatesVariablePathSegments() {
        assertEquals("/api/v1/users/{userId}/orders/{orderId}",
                PathTemplater.template("/api/v1/users/1001/orders/550e8400-e29b-41d4-a716-446655440000").template());
        assertEquals("/api/v2/categories/{categoryId}", PathTemplater.template("/api/v2/categories/42").template());
        assertEquals("/static/about", PathTemplater.template("/static/about").template());
        assertEquals("/products/{productId}", PathTemplater.template("/products/sku-7781a2b3c4").template());
        assertEquals("/users/{userEmail}", PathTemplater.template("/users/alice@example.test").template());
        var r = PathTemplater.template("/a/1/b/2");
        assertEquals(2, r.vars().size());
        assertEquals("1", r.vars().get(0).value());
    }

    @Test
    void repositoryAggregatesAndFlags() {
        ApiRepository repo = new ApiRepository();
        DemoData.seed(repo, "https://shop.example.test");
        List<Endpoint> eps = repo.endpoints();
        Endpoint user = eps.stream().filter(e -> e.path.equals("/api/v1/users/{userId}") && e.method.equals("GET")).findFirst().orElseThrow();
        assertEquals(2, user.hits, "alice + bob hits merge into one template");
        assertTrue(user.flags.contains("idor-candidate"));
        assertTrue(user.flags.contains("multi-session"));
        assertTrue(user.params.get("PATH:userId").examples.containsAll(List.of("1001", "1002")));
        Endpoint ext = eps.stream().filter(e -> e.host.equals("cdn.analytics-partner.test")).findFirst().orElseThrow();
        assertTrue(ext.external);
        Endpoint post = eps.stream().filter(e -> e.method.equals("POST") && e.path.equals("/api/v1/orders")).findFirst().orElseThrow();
        assertNotNull(post.requestSchema);
        assertTrue(post.params.containsKey("BODY:/shipping/zip"));
        // tool traffic and static assets are ignored
        assertFalse(repo.record(ObservedExchange.of("GET", "https://shop.example.test/app.js", 200, "x")));
        assertFalse(repo.record(ObservedExchange.of("GET", "https://shop.example.test/api/x", 200, "{}").header(ApiRepository.TOOL_HEADER, "ffuf")));
        // the value index links ids to the sessions that used them
        assertFalse(repo.sessionsForValue("1002").isEmpty());
        assertTrue(repo.stats().path("endpoints").asInt() > 10);
    }

    @Test
    void capturesAspxFetchAndPostAsEndpoints() {
        ApiRepository repo = new ApiRepository();
        // A classic ASP.NET WebForms postback: a POST that navigates the document (Sec-Fetch-Dest:
        // document) and answers with HTML. It is real attack surface and must land as an endpoint,
        // not be filed away as a page view, while the framework plumbing fields are dropped.
        ObservedExchange post = ObservedExchange.of("POST", "https://app.test/Account/Login.aspx", 200, "<html><body>ok</body></html>")
                .header("Sec-Fetch-Dest", "document")
                .body("application/x-www-form-urlencoded", "__VIEWSTATE=%2FwEPDw&__EVENTVALIDATION=%2FwEdAA&username=alice&password=secret");
        assertTrue(repo.record(post), "aspx form post is recorded");
        Endpoint ep = repo.endpoints().stream()
                .filter(e -> e.method.equals("POST") && e.path.equals("/Account/Login.aspx")).findFirst().orElseThrow();
        assertTrue(ep.params.containsKey("BODY:username"), "application fields are captured");
        assertTrue(ep.params.containsKey("BODY:password"));
        assertFalse(ep.params.containsKey("BODY:__VIEWSTATE"), "WebForms plumbing is dropped");
        assertFalse(ep.params.containsKey("BODY:__EVENTVALIDATION"));

        // A GET fetch for an HTML fragment, flagged by an ASP.NET AJAX marker, is an API call.
        assertEquals(ApiRepository.Kind.API, ApiRepository.classify(
                ObservedExchange.of("GET", "https://app.test/Widget.aspx", 200, "<div>frag</div>").header("X-MicrosoftAjax", "Delta=true")));
        // A fetch() GET (Sec-Fetch-Dest: empty) returning HTML is an API call, not a page.
        assertEquals(ApiRepository.Kind.API, ApiRepository.classify(
                ObservedExchange.of("GET", "https://app.test/Data.ashx", 200, "<x/>").header("Sec-Fetch-Dest", "empty")));
        // A plain top-level document load returning HTML is still a page.
        assertEquals(ApiRepository.Kind.PAGE, ApiRepository.classify(
                ObservedExchange.of("GET", "https://app.test/Home.aspx", 200, "<html></html>").header("Sec-Fetch-Dest", "document")));
    }

    @Test
    void exportsValidOpenApi() throws Exception {
        ApiRepository repo = new ApiRepository();
        DemoData.seed(repo, "https://shop.example.test");
        ObjectNode doc = OpenApiExporter.build(repo.endpoints(), OpenApiExporter.Options.all());
        String yaml = OpenApiExporter.toYaml(doc);
        JsonNode back = new ObjectMapper(new YAMLFactory()).readTree(yaml);
        assertEquals("3.0.3", back.path("openapi").asText());
        JsonNode op = back.path("paths").path("/api/v1/users/{userId}").path("get");
        assertFalse(op.isMissingNode());
        assertEquals("userId", op.path("parameters").get(0).path("name").asText());
        assertEquals("integer", op.path("parameters").get(0).path("schema").path("type").asText());
        assertTrue(back.path("components").path("securitySchemes").has("cookieAuth"));
        ObjectNode one = OpenApiExporter.build(repo.endpoints(), new OpenApiExporter.Options("cdn.analytics-partner.test", null, "x"));
        assertEquals(1, one.path("paths").size());
    }

    @Test
    void generatesPayloadsAndMatches() {
        PayloadSpec s = new PayloadSpec();
        s.type = "EXPRESSION";
        s.expression = "range(1,5)\nformat(\"user%03d\", range(1,2))\nlist(a,\"b,c\")";
        assertEquals(List.of("1", "2", "3", "4", "5", "user001", "user002", "a", "b,c"), PayloadGenerator.generate(s));
        PayloadSpec b = new PayloadSpec();
        b.type = "BRUTE";
        b.charset = "ab";
        b.minLength = 1;
        b.maxLength = 2;
        assertEquals(6, PayloadGenerator.generate(b).size());
        PayloadSpec d = new PayloadSpec();
        d.wordlists = List.of("ids", "usernames");
        assertTrue(PayloadGenerator.generate(d).size() > 1000);
        b.maxLength = 30;
        assertThrows(IllegalArgumentException.class, () -> PayloadGenerator.generate(b));

        MatchRules r = new MatchRules();
        assertTrue(r.matches(200, 10, () -> ""));
        assertFalse(r.matches(404, 10, () -> ""));
        r.matchRegex = "\"email\"";
        assertTrue(r.matches(404, 10, () -> "{\"email\":1}"));
        assertFalse(r.matches(200, 10, () -> "{}"));
        r.filterStatus = "404,500-599";
        assertEquals(List.of("-mc", "all", "-fc", "404,500-599"), r.ffufArgs());
    }

    @Test
    void rendersTemplatesAndParsesToolOutput() {
        ApiRepository repo = new ApiRepository();
        DemoData.seed(repo, "https://shop.example.test");
        Endpoint post = repo.endpoints().stream().filter(e -> e.method.equals("POST") && e.path.equals("/api/v1/orders")).findFirst().orElseThrow();
        Endpoint full = repo.get(post.id);
        List<InsertionPoint> pts = InsertionPoints.compute(full);
        InsertionPoint qty = pts.stream().filter(p -> p.location == ParamLocation.BODY && p.name.equals("/items/0/qty")).findFirst().orElseThrow();
        InsertionPoint zip = pts.stream().filter(p -> p.name.equals("/shipping/zip")).findFirst().orElseThrow();
        String raw = InsertionPoints.render(InsertionPoints.baseRequest(full), List.of(qty, zip), p -> p == qty ? "FUZZ1" : "FUZZ2", "ffuf");
        assertTrue(raw.contains("\"qty\":FUZZ1"), "numeric fields stay unquoted: " + raw);
        assertTrue(raw.contains("\"zip\":\"FUZZ2\""));
        assertTrue(raw.contains(ApiRepository.TOOL_HEADER + ": ffuf"));
        assertFalse(raw.toLowerCase().contains("content-length"));

        Endpoint search = repo.endpoints().stream().filter(e -> e.path.equals("/api/v1/search")).findFirst().orElseThrow();
        Endpoint sf = repo.get(search.id);
        InsertionPoint uid = InsertionPoints.compute(sf).stream().filter(p -> p.name.equals("uid")).findFirst().orElseThrow();
        String q = InsertionPoints.render(InsertionPoints.baseRequest(sf), List.of(uid), p -> "${fuzz}", null);
        assertTrue(q.startsWith("GET /api/v1/search?q=shoes&sort=price&uid=${fuzz} HTTP/1.1"), q);

        var f = SstimapCheck.parse(List.of("[+] SSTImap identified the following injection point:", "",
                "  Query parameter: name", "  Engine: Jinja2", "  Injection: {{*}}", "  Context: text", "  Technique: render",
                "  Capabilities:", "    Shell command execution: ok", "    Code evaluation: ok, python code"));
        assertTrue(f.path("vulnerable").asBoolean());
        assertEquals("Jinja2", f.path("engine").asText());
        assertEquals("name", f.path("parameter").asText());
        assertFalse(SstimapCheck.parse(List.of("[-] Tested parameters appear to be not injectable.")).path("vulnerable").asBoolean());

        assertEquals(List.of(8081), BurpProxyDetector.parseListenerPorts(
                "{\"proxy\":{\"request_listeners\":[{\"listener_port\":8081,\"running\":true},{\"listener_port\":9000,\"running\":false}]}}"));
    }
}
