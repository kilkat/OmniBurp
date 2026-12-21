package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.lab.ExternalLab;
import com.omniburp.lab.LabCrawler;
import com.omniburp.lab.VulnLab;
import com.omniburp.net.JdkHttpSender;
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
import java.util.Base64;
import java.util.List;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Feature-by-feature end-to-end QA against the deliberately vulnerable local lab (Java / Python / Node targets).
 * Traffic is crawled into the collector like Burp's proxy would record it; every check then runs through the dashboard's HTTP API
 * and must find the planted vulnerability — and stay quiet on the safe reference endpoints.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class LabE2eTest {
    private VulnLab java;
    private ExternalLab py;
    private ExternalLab node;
    private OmniBurpCore core;
    private String base;
    private String token;
    private final HttpClient http = HttpClient.newHttpClient();

    /** A finding flattened for assertions. */
    record F(String severity, String title, String check, String path, String location, String origin) {
        @Override
        public String toString() {
            return severity + " | " + title + " | " + check + " | " + path + " | " + location;
        }
    }

    @BeforeAll
    void setUp() throws Exception {
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        java = new VulnLab();
        py = ExternalLab.python(core.toolchain.python()).orElse(null);
        node = ExternalLab.node().orElse(null);
        LabCrawler crawler = new LabCrawler(core.repo);
        crawler.crawlJava(java.base());
        if (py != null) crawler.crawlPython(py.base());
        if (node != null) crawler.crawlNode(node.base());
        core.start(0);
        base = "http://127.0.0.1:" + core.server.port();
        token = core.server.token();
        System.out.println("[lab] " + String.join(" · ", LabCrawler.labSummary(java, py, node)));
    }

    @AfterAll
    void tearDown() {
        core.stop();
        java.close();
        if (py != null) py.close();
        if (node != null) node.close();
    }

    // ------------------------------------------------------------------ helpers

    private HttpResponse<String> call(String method, String path, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).header("X-OmniBurp-Token", token);
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (body != null) b.header("Content-Type", "application/json");
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode api(String method, String path, String body) throws Exception {
        HttpResponse<String> r = call(method, path, body);
        assertEquals(200, r.statusCode(), method + " " + path + " -> " + r.body());
        return Json.tree(r.body());
    }

    private static String q(String s) {
        return Json.write(s);
    }

    /** Endpoint id by origin and templated path (a trailing "{" matches any path parameter name). */
    private String ep(String origin, String path) throws Exception {
        List<String> seen = new ArrayList<>();
        for (JsonNode e : api("GET", "/api/endpoints", null).path("items")) {
            String p = e.path("path").asText();
            seen.add(e.path("method").asText() + " " + e.path("origin").asText() + p);
            boolean match = path.endsWith("{") ? p.startsWith(path) : p.equals(path);
            if (match && e.path("origin").asText().equals(origin)) return e.path("id").asText();
        }
        throw new AssertionError("endpoint not collected: " + origin + path + " in " + seen);
    }

    private List<F> scan(List<String> endpointIds, String check, String options) throws Exception {
        String body = "{\"endpointIds\":" + Json.write(Json.valueToTree(endpointIds)) + ",\"checks\":[\"" + check + "\"],\"options\":{\""
                + check + "\":" + (options == null ? "{}" : options) + "}}";
        JsonNode job = api("POST", "/api/scan/jobs", body);
        String id = job.path("id").asText();
        for (int i = 0; i < 2400; i++) {
            JsonNode j = api("GET", "/api/scan/jobs/" + id, null);
            String st = j.path("status").asText();
            if (!st.equals("running") && !st.equals("queued")) {
                assertEquals("done", st, j.toString());
                for (JsonNode c : j.path("checks")) {
                    assertFalse(c.path("status").asText().equals("failed"), "check failed: " + c + "\nlog: " + j.path("log"));
                }
                List<F> out = new ArrayList<>();
                for (JsonNode f : j.path("items")) {
                    String url = f.path("url").asText("");
                    String path = url.isEmpty() ? "" : URI.create(url.replace(" ", "%20")).getRawPath();
                    String origin = url.isEmpty() ? "" : url.substring(0, url.indexOf('/', url.indexOf("//") + 2));
                    out.add(new F(f.path("severity").asText(), f.path("title").asText(), f.path("check").asText(), path,
                            f.path("location").asText(""), origin));
                }
                System.out.println("[lab] " + check + ": " + out.size() + " finding(s), " + j.path("requests").asInt() + " requests");
                out.forEach(f -> System.out.println("[lab]   " + f));
                return out;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("scan did not finish: " + check);
    }

    private static boolean any(List<F> fs, Predicate<F> p) {
        return fs.stream().anyMatch(p);
    }

    private static boolean severe(F f) {
        return f.severity.equals("critical") || f.severity.equals("high") || f.severity.equals("medium");
    }

    // ------------------------------------------------------------------ collection

    @Test
    void collectorFlagsJwtSerializedAndTracksTokens() throws Exception {
        JsonNode me = api("GET", "/api/endpoints/" + ep(java.base(), "/api/me"), null);
        assertTrue(me.path("flags").toString().contains("\"jwt\""), me.path("flags").toString());
        JsonNode prefs = api("GET", "/api/endpoints/" + ep(java.base(), "/api/preferences"), null);
        assertTrue(prefs.path("flags").toString().contains("\"serialized\""), prefs.path("flags").toString());
        assertFalse(prefs.path("flags").toString().contains("\"encoded\""), "a serialized cookie seen twice is not also 'encoded': " + prefs.path("flags"));
        JsonNode users = api("GET", "/api/endpoints/" + ep(java.base(), "/api/users/{"), null);
        assertTrue(users.path("flags").toString().contains("idor-candidate"), users.path("flags").toString());

        JsonNode imp = api("GET", "/api/endpoints/" + ep(java.base(), "/api/import"), null);
        assertTrue(imp.path("responses").has("200") && !imp.path("responses").has("400"), "normal import works: " + imp.path("responses"));

        JsonNode tokens = api("GET", "/api/jwt/tokens", null);
        List<String> subs = new ArrayList<>();
        for (JsonNode t : tokens) {
            subs.add(t.path("subject").asText());
            assertEquals("HS256", t.path("alg").asText());
            assertTrue(t.path("endpoints").size() >= 5, "token seen on many endpoints: " + t);
        }
        assertTrue(subs.contains("alice") && subs.contains("bob"), subs.toString());

        JsonNode decoded = api("GET", "/api/endpoints/" + ep(java.base(), "/api/preferences") + "/decoded", null);
        boolean javaSer = false, jwt = false;
        for (JsonNode d : decoded) {
            if (d.path("where").asText().equals("cookie:state") && d.path("serialized").asText().contains("Java")) javaSer = true;
            if (d.path("where").asText().equals("header:Authorization") && d.path("chain").asText().contains("jwt")) jwt = true;
        }
        assertTrue(javaSer && jwt, decoded.toString());
        assertTrue(api("GET", "/api/stats", null).path("tokens").asInt() >= 2);
    }

    // ------------------------------------------------------------------ injection

    @Test
    void sqliCheckFindsErrorAndBooleanBasedButNotPreparedStatements() throws Exception {
        String byCategory = ep(java.base(), "/api/products");
        String byId = ep(java.base(), "/api/products/{");
        String search = ep(java.base(), "/api/items");
        String item = ep(java.base(), "/api/items/{");
        List<F> fs = scan(List.of(byCategory, byId, search, item), "sqli", null);
        assertTrue(any(fs, f -> f.title.equals("SQL injection (error-based)") && f.path.equals("/api/products") && f.location.contains("category")), fs.toString());
        assertTrue(any(fs, f -> f.title.equals("SQL injection (boolean-based)") && f.path.startsWith("/api/products/")), fs.toString());
        assertFalse(any(fs, f -> f.path.startsWith("/api/items")), "prepared statements must not be flagged: " + fs);
    }

    @Test
    void sstiCheckFindsJinja2ButNotTemplateVariables() throws Exception {
        assumeTrue(py != null, "python + jinja2 not available");
        List<F> fs = scan(List.of(ep(py.base(), "/api/hello"), ep(py.base(), "/api/greet"), ep(py.base(), "/api/safe")), "ssti", null);
        assertTrue(any(fs, f -> f.title.startsWith("Server-side template injection") && f.path.equals("/api/hello") && f.location.contains("name")), fs.toString());
        assertTrue(any(fs, f -> f.title.startsWith("Server-side template injection") && f.path.equals("/api/greet")), fs.toString());
        assertFalse(any(fs, f -> f.path.equals("/api/safe")), "template variables are safe: " + fs);
        assertTrue(any(fs, f -> f.path.equals("/api/hello") && f.title.contains("(Jinja2 (Python))")), "engine fingerprinted as Jinja2: " + fs);
    }

    @Test
    void prototypePollutionCheckFindsMergeAndQuerySinks() throws Exception {
        assumeTrue(node != null, "node not available");
        try {
            List<F> fs = scan(List.of(ep(node.base(), "/api/profile"), ep(node.base(), "/api/search"), ep(node.base(), "/api/settings")),
                    "proto-pollution", null);
            assertTrue(any(fs, f -> f.title.startsWith("Server-side prototype pollution") && f.path.equals("/api/profile")), fs.toString());
            assertTrue(any(fs, f -> f.title.equals("Prototype pollution via query string") && f.path.equals("/api/search")), fs.toString());
            assertFalse(any(fs, f -> f.path.equals("/api/settings")), "guarded merge must not be flagged: " + fs);
        } finally {
            http.send(HttpRequest.newBuilder(URI.create(node.base() + "/__lab/reset")).POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString());
        }
    }

    // ------------------------------------------------------------------ deserialization

    @Test
    void deserializationCheckFindsJavaPickleAndJacksonTyping() throws Exception {
        List<String> ids = new ArrayList<>(List.of(ep(java.base(), "/api/preferences"), ep(java.base(), "/api/import"), ep(java.base(), "/api/items")));
        if (py != null) ids.add(ep(py.base(), "/api/prefs"));
        List<F> fs = scan(ids, "deserialization", null);
        assertTrue(any(fs, f -> f.severity.equals("high") && f.title.startsWith("Server deserializes client-supplied") && f.path.equals("/api/preferences")
                && f.location.contains("state")), fs.toString());
        assertTrue(any(fs, f -> f.title.startsWith("Polymorphic JSON deserialization") && f.path.equals("/api/import")), fs.toString());
        assertFalse(any(fs, f -> f.severity.equals("high") && f.path.equals("/api/items")), "items only carries the cookie, it never deserializes it: " + fs);
        if (py != null) {
            assertTrue(any(fs, f -> f.severity.equals("high") && f.path.equals("/api/prefs") && f.location.contains("prefs")), fs.toString());
        }
    }

    // ------------------------------------------------------------------ framework / exposures

    @Test
    void frameworkCheckFingerprintsAndFindsExposures() throws Exception {
        List<String> ids = new ArrayList<>(List.of(ep(java.base(), "/api/me"), ep(java.base(), "/api/import")));
        if (node != null) ids.add(ep(node.base(), "/api/status"));
        List<F> fs = scan(ids, "framework", null);
        for (String t : List.of("Spring Boot Actuator index exposed", "Spring Boot Actuator /env exposed", "Git repository exposed (.git)",
                "GraphQL introspection enabled", "OpenAPI specification exposed", "Stack trace disclosed on malformed input")) {
            assertTrue(any(fs, f -> f.title.equals(t) && f.origin.equals(java.base())), t + " missing: " + fs);
        }
        assertTrue(any(fs, f -> f.title.startsWith("Technology fingerprint") && f.title.contains("Java") && f.origin.equals(java.base())), fs.toString());
        assertFalse(any(fs, f -> f.title.contains("Jolokia") || f.title.contains("phpinfo") || f.title.contains("WordPress")), "soft-404 aware: " + fs);
        if (node != null) {
            assertTrue(any(fs, f -> f.title.startsWith("Technology fingerprint") && f.title.contains("Express") && f.origin.equals(node.base())), fs.toString());
            assertFalse(any(fs, f -> severe(f) && f.origin.equals(node.base())), "node lab has no exposures: " + fs);
        }
    }

    // ------------------------------------------------------------------ JWT

    @Test
    void jwtCheckFindsWeakSecretAlgNoneAndMissingVerification() throws Exception {
        String me = ep(java.base(), "/api/me");
        String orders = ep(java.base(), "/api/orders");
        String users = ep(java.base(), "/api/users/{");
        String products = ep(java.base(), "/api/products");
        List<F> fs = scan(List.of(me, orders, users, products), "jwt", null);
        assertTrue(any(fs, f -> f.title.equals("Weak JWT HMAC secret")), fs.toString());
        assertTrue(any(fs, f -> f.title.equals("JWT alg=none accepted") && f.path.equals("/api/me")), fs.toString());
        assertTrue(any(fs, f -> f.title.equals("Expired JWT accepted") && f.path.equals("/api/me")), fs.toString());
        assertTrue(any(fs, f -> f.title.equals("JWT signature is not verified") && f.path.equals("/api/orders")), fs.toString());
        assertFalse(any(fs, f -> f.severity.equals("critical") && f.path.startsWith("/api/users/")), "strict verification: " + fs);
        assertFalse(any(fs, f -> f.path.equals("/api/products") && !f.title.equals("Weak JWT HMAC secret")), "public endpoint ignores the token: " + fs);
    }

    @Test
    void jwtToolDecodesCracksForgesAndReplays() throws Exception {
        String me = ep(java.base(), "/api/me");
        String users = ep(java.base(), "/api/users/{");
        String t = api("GET", "/api/jwt/tokens", null).get(0).path("token").asText();
        JsonNode view = api("POST", "/api/jwt/decode", "{\"token\":" + q("Bearer " + t) + "}");
        assertEquals("HS256", view.path("alg").asText());
        assertTrue(view.path("times").has("exp"));

        JsonNode crack = api("POST", "/api/jwt/crack", "{\"token\":" + q(t) + "}");
        assertEquals("secret", crack.path("secret").asText(), crack.toString());
        assertTrue(api("POST", "/api/jwt/verify", "{\"token\":" + q(t) + ",\"key\":\"secret\"}").path("valid").asBoolean());
        assertFalse(api("POST", "/api/jwt/verify", "{\"token\":" + q(t) + ",\"key\":\"nope\"}").path("valid").asBoolean());

        // forge an admin token with the cracked secret and replay it
        String payload = Json.write(view.path("payload")).replace("\"role\":\"user\"", "\"role\":\"admin\"").replaceAll("\"sub\":\"\\w+\"", "\"sub\":\"admin\"");
        JsonNode signed = api("POST", "/api/jwt/sign", "{\"headerText\":" + q(Json.write(view.path("header"))) + ",\"payloadText\":" + q(payload)
                + ",\"alg\":\"HS256\",\"key\":\"secret\"}");
        JsonNode replay = api("POST", "/api/jwt/replay", "{\"endpointId\":" + q(me) + ",\"token\":" + q(signed.path("token").asText()) + "}");
        assertEquals(200, replay.path("status").asInt(), replay.toString());
        assertTrue(replay.path("response").asText().contains("\"role\":\"admin\""), replay.path("response").asText());
        assertTrue(replay.path("request").asText().contains("X-OmniBurp-Tool: jwt"));

        // attack variants: alg none works on /api/me, nothing works on the strictly verified /api/users/{id}
        JsonNode attacks = api("POST", "/api/jwt/attacks", "{\"token\":" + q(t) + "}");
        String none = null;
        for (JsonNode a : attacks) if (a.path("name").asText().toLowerCase().contains("none")) none = a.path("token").asText();
        assertTrue(none != null && attacks.size() >= 6, attacks.toString());
        assertEquals(200, api("POST", "/api/jwt/replay", "{\"endpointId\":" + q(me) + ",\"token\":" + q(none) + "}").path("status").asInt());
        assertEquals(401, api("POST", "/api/jwt/replay", "{\"endpointId\":" + q(users) + ",\"token\":" + q(none) + "}").path("status").asInt());

        // RS256 round trip with a generated key
        JsonNode keys = api("POST", "/api/jwt/keygen", "{\"type\":\"rsa\"}");
        JsonNode rs = api("POST", "/api/jwt/sign", "{\"headerText\":\"{\\\"alg\\\":\\\"RS256\\\",\\\"typ\\\":\\\"JWT\\\"}\",\"payloadText\":\"{\\\"sub\\\":\\\"x\\\"}\",\"key\":"
                + q(keys.path("privatePem").asText()) + "}");
        assertTrue(api("POST", "/api/jwt/verify", "{\"token\":" + q(rs.path("token").asText()) + ",\"key\":" + q(keys.path("publicPem").asText()) + "}")
                .path("valid").asBoolean());
        JsonNode es = api("POST", "/api/jwt/keygen", "{\"type\":\"ec\"}");
        JsonNode esTok = api("POST", "/api/jwt/sign", "{\"headerText\":\"{\\\"alg\\\":\\\"ES256\\\"}\",\"payloadText\":\"{}\",\"key\":" + q(es.path("privatePem").asText()) + "}");
        assertTrue(api("POST", "/api/jwt/verify", "{\"token\":" + q(esTok.path("token").asText()) + ",\"key\":" + q(es.path("publicPem").asText()) + "}")
                .path("valid").asBoolean());
    }

    // ------------------------------------------------------------------ decoder

    @Test
    void magicDecoderUnwrapsLayersAndTransformsChain() throws Exception {
        // base64( url( {"user":"admin"} ) )
        String layered = Base64.getEncoder().encodeToString("%7B%22user%22%3A%22admin%22%7D".getBytes());
        JsonNode m = api("POST", "/api/decode/magic", "{\"input\":" + q(layered) + "}");
        assertEquals("base64 → url", m.path("chain").asText(), m.toString());
        assertEquals("{\"user\":\"admin\"}", m.path("output").asText());
        assertTrue(m.path("hints").toString().contains("JSON"), m.toString());

        String cookie = api("GET", "/api/endpoints/" + ep(java.base(), "/api/preferences"), null).path("samples").get(0).path("request").asText()
                .replaceAll("(?s).*state=([A-Za-z0-9+/=]+).*", "$1");
        JsonNode ser = api("POST", "/api/decode/magic", "{\"input\":" + q(cookie) + "}");
        assertTrue(ser.path("hints").toString().contains("Java serialized"), ser.toString());

        JsonNode tx = api("POST", "/api/decode/transform", "{\"input\":\"hello world\",\"ops\":[\"gzip-compress\",\"base64-encode\",\"base64-decode\",\"gzip-decompress\",\"sha256\"]}");
        assertEquals(5, tx.path("steps").size());
        assertEquals("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", tx.path("output").asText());
        assertTrue(api("GET", "/api/decode/ops", null).has("unicode-unescape"));
        assertEquals(400, call("POST", "/api/decode/transform", "{\"input\":\"x\",\"ops\":[\"nope\"]}").statusCode());
    }

    // ------------------------------------------------------------------ IDOR through the scanner

    @Test
    void idorCheckFindsForeignProfileButRespectsOwnership() throws Exception {
        List<F> fs = scan(List.of(ep(java.base(), "/api/users/{"), ep(java.base(), "/api/items/{"), ep(java.base(), "/api/products"),
                        ep(java.base(), "/api/products/{")), "idor",
                "{\"owner\":\"original\",\"ownerPrivilege\":\"1\",\"swapIds\":true}");
        assertTrue(any(fs, f -> f.title.equals("IDOR: another user's resource returned") && f.severity.equals("high") && f.path.startsWith("/api/users/")), fs.toString());
        assertFalse(any(fs, f -> severe(f) && f.path.startsWith("/api/items/")), "owner-checked items: " + fs);
        // public catalog: the anonymous crawler used /api/products, and product ids are readable without credentials
        assertFalse(any(fs, f -> f.path.equals("/api/products")), "endpoint called anonymously by the app is public: " + fs);
        assertFalse(any(fs, f -> f.path.startsWith("/api/products/") && f.title.startsWith("IDOR:")), "ids on an anonymous-open endpoint are not IDOR: " + fs);
    }

    // ------------------------------------------------------------------ multi-check job

    @Test
    void oneJobRunsSeveralChecksAndMergesFindings() throws Exception {
        String body = "{\"endpointIds\":[" + q(ep(java.base(), "/api/products")) + "," + q(ep(java.base(), "/api/me")) + "],"
                + "\"checks\":[\"sqli\",\"jwt\",\"ssti\"],\"options\":{\"jwt\":{\"active\":false}}}";
        JsonNode job = api("POST", "/api/scan/jobs", body);
        JsonNode j = null;
        for (int i = 0; i < 1200; i++) {
            j = api("GET", "/api/scan/jobs/" + job.path("id").asText(), null);
            if (j.path("status").asText().equals("done")) break;
            Thread.sleep(100);
        }
        assertEquals("done", j.path("status").asText(), j.toString());
        assertEquals(3, j.path("checks").size());
        List<String> checks = new ArrayList<>();
        for (JsonNode f : j.path("items")) checks.add(f.path("check").asText());
        assertTrue(checks.contains("sqli") && checks.contains("jwt"), checks.toString());
        assertTrue(j.path("severities").path("high").asInt() >= 2, j.path("severities").toString());
        String fid = j.path("items").get(0).path("id").asText();
        JsonNode full = api("GET", "/api/scan/jobs/" + job.path("id").asText() + "/findings/" + fid, null);
        assertFalse(full.path("request").asText().isEmpty(), "finding detail carries the request");
        assertTrue(api("GET", "/api/scan/jobs/" + job.path("id").asText() + "?check=sqli&severity=high", null).path("items").size() >= 1);
    }
}
