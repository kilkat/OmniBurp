package com.omniburp.lab;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.InvalidTypeIdException;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Deliberately vulnerable "Spring Boot style" API used for end-to-end QA. Loopback only, test sources only.
 *
 * <pre>
 *  POST /api/auth/login            HS256 JWT signed with the weak secret "secret"; sets a Java-serialized `state` cookie
 *  GET  /api/me                    accepts alg "none" and ignores exp                         (JWT)
 *  GET  /api/orders                decodes the JWT without verifying the signature            (JWT)
 *  GET  /api/users/{id}            any logged-in user can read any profile                    (IDOR)
 *  GET  /api/items/{id}            owner-checked                                              (safe reference)
 *  GET  /api/items?q=              prepared statement, JSON-escaped echo                      (safe reference)
 *  GET  /api/products?category=    string-concatenated SQL, database error echoed             (SQLi, error-based)
 *  GET  /api/products/{id}         numeric SQL concatenation, generic 500                     (SQLi, boolean-based)
 *  GET  /api/preferences           ObjectInputStream on the `state` cookie                    (Java deserialization)
 *  POST /api/import                Jackson default typing with "@class"; stack trace on bad JSON
 *  GET  /actuator, /actuator/env, /.git/HEAD, POST /graphql (introspection), GET /v3/api-docs   (exposures)
 * </pre>
 *
 * The deserialization sinks are restricted to harmless JDK / lab classes (allow-list filter / type validator) so the lab
 * shows every observable symptom of the bug class without actually being exploitable for code execution.
 */
public final class VulnLab implements AutoCloseable {
    public static final String JWT_SECRET = "secret";

    record User(int id, String username, String password, String role, String email) {}

    static final List<User> USERS = List.of(
            new User(1, "alice", "alice123", "user", "alice@lab.test"),
            new User(2, "bob", "bob123", "user", "bob@lab.test"),
            new User(3, "admin", "admin123", "admin", "admin@lab.test"));

    /** Target type of /api/import (non-final so Jackson default typing applies to it). */
    public static class ImportRequest {
        public String name;
        public int quantity;
        public HashMap<String, String> meta;   // concrete, String values: typed only when a client adds "@class"
    }

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final ObjectMapper TYPED = JsonMapper.builder()
            .activateDefaultTyping(BasicPolymorphicTypeValidator.builder().allowIfSubType("com.omniburp.lab.").allowIfSubType("java.util.").build(),
                    ObjectMapper.DefaultTyping.NON_FINAL, com.fasterxml.jackson.annotation.JsonTypeInfo.As.PROPERTY)
            .enable(MapperFeature.USE_BASE_TYPE_AS_DEFAULT_IMPL)
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    private final HttpServer server;
    private final ExecutorService pool = Executors.newFixedThreadPool(16);
    private final Connection db;

    public VulnLab() throws Exception {
        this(0);
    }

    public VulnLab(int port) throws Exception {
        db = DriverManager.getConnection("jdbc:h2:mem:lab" + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1");
        try (Statement s = db.createStatement()) {
            s.execute("CREATE TABLE products(id INT PRIMARY KEY, name VARCHAR(80), category VARCHAR(40), price DECIMAL(10,2))");
            s.execute("INSERT INTO products VALUES (1,'Laser pointer','gadgets',9.90),(2,'Smart lamp','gadgets',39.00),"
                    + "(3,'Drill','tools',89.50),(4,'Hammer','tools',15.00),(5,'Cookbook','books',22.00),(6,'Atlas','books',30.00)");
            s.execute("CREATE TABLE items(id INT PRIMARY KEY, owner INT, name VARCHAR(80))");
            s.execute("INSERT INTO items VALUES (101,1,'alice widget'),(102,1,'alice gizmo'),(201,2,'bob widget')");
        }
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 64);
        server.setExecutor(pool);
        server.createContext("/", this::handle);
        server.start();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    public String base() {
        return "http://127.0.0.1:" + port();
    }

    @Override
    public void close() {
        server.stop(0);
        pool.shutdownNow();
        try {
            db.close();
        } catch (SQLException ignored) {
            // in-memory
        }
    }

    // ------------------------------------------------------------------ HTTP plumbing

    private record Resp(int status, String type, String body, Map<String, String> headers) {
        static Resp json(int status, Object o) {
            try {
                return new Resp(status, "application/json", o instanceof String s ? s : JSON.writeValueAsString(o), new LinkedHashMap<>());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }

        static Resp text(int status, String type, String body) {
            return new Resp(status, type, body, new LinkedHashMap<>());
        }

        Resp header(String k, String v) {
            headers.put(k, v);
            return this;
        }
    }

    private void handle(HttpExchange ex) throws IOException {
        Resp r;
        try {
            r = route(ex);
        } catch (Exception e) {
            r = Resp.json(500, springError(500, "Internal Server Error", ex.getRequestURI().getPath(), null));
        }
        byte[] b = r.body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", r.type + (r.type.startsWith("text/") || r.type.contains("json") ? ";charset=UTF-8" : ""));
        r.headers.forEach((k, v) -> ex.getResponseHeaders().add(k, v));
        ex.sendResponseHeaders(r.status, b.length == 0 ? -1 : b.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(b);
        }
    }

    private static ObjectNode springError(int status, String error, String path, String message) {
        ObjectNode o = JSON.createObjectNode();
        o.put("timestamp", Instant.now().toString());
        o.put("status", status);
        o.put("error", error);
        if (message != null) o.put("message", message);
        o.put("path", path);
        return o;
    }

    private static Map<String, String> query(String q) {
        Map<String, String> m = new LinkedHashMap<>();
        if (q == null || q.isEmpty()) return m;
        for (String kv : q.split("&")) {
            int i = kv.indexOf('=');
            String k = URLDecoder.decode(i < 0 ? kv : kv.substring(0, i), StandardCharsets.UTF_8);
            String v = i < 0 ? "" : URLDecoder.decode(kv.substring(i + 1), StandardCharsets.UTF_8);
            m.putIfAbsent(k, v);
        }
        return m;
    }

    private static Map<String, String> cookies(HttpExchange ex) {
        Map<String, String> m = new HashMap<>();
        for (String h : ex.getRequestHeaders().getOrDefault("Cookie", List.of())) {
            for (String part : h.split(";")) {
                int i = part.indexOf('=');
                if (i > 0) m.put(part.substring(0, i).trim(), part.substring(i + 1).trim());
            }
        }
        return m;
    }

    private Resp route(HttpExchange ex) throws Exception {
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        Map<String, String> q = query(ex.getRequestURI().getRawQuery());
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);

        if (path.equals("/") && method.equals("GET")) {
            return Resp.text(200, "text/html", "<!doctype html><title>Lab shop</title><h1>Lab shop</h1><a href=\"/api/products?category=gadgets\">Gadgets</a>")
                    .header("Set-Cookie", "JSESSIONID=" + UUID.randomUUID().toString().replace("-", "").toUpperCase() + "; Path=/; HttpOnly");
        }
        if (path.equals("/api/auth/login") && method.equals("POST")) return login(body);
        if (path.equals("/api/me")) return me(ex);
        if (path.equals("/api/orders")) return orders(ex);
        if (path.startsWith("/api/users/")) return user(ex, path.substring("/api/users/".length()));
        if (path.equals("/api/items")) return searchItems(q.getOrDefault("q", ""));
        if (path.startsWith("/api/items/")) return item(ex, path.substring("/api/items/".length()));
        if (path.equals("/api/products")) return productsByCategory(q.getOrDefault("category", ""), path);
        if (path.startsWith("/api/products/")) return productById(path.substring("/api/products/".length()), path);
        if (path.equals("/api/preferences")) return preferences(cookies(ex).get("state"), path);
        if (path.equals("/api/import") && method.equals("POST")) return importData(body, path);
        Resp exposed = exposures(method, path);
        if (exposed != null) return exposed;
        return Resp.json(404, springError(404, "Not Found", path, null));
    }

    // ------------------------------------------------------------------ auth / JWT

    private Resp login(String body) throws Exception {
        JsonNode b;
        try {
            b = JSON.readTree(body);
        } catch (IOException e) {
            return Resp.json(400, springError(400, "Bad Request", "/api/auth/login", null));
        }
        for (User u : USERS) {
            if (u.username.equals(b.path("username").asText()) && u.password.equals(b.path("password").asText())) {
                long now = Instant.now().getEpochSecond();
                ObjectNode p = JSON.createObjectNode();
                p.put("sub", u.username).put("uid", u.id).put("role", u.role).put("iat", now).put("exp", now + 3600);
                String token = sign(p);
                ObjectNode o = JSON.createObjectNode();
                o.put("token", token);
                o.set("user", userJson(u));
                Map<String, Object> prefs = new HashMap<>();
                prefs.put("theme", "dark");
                prefs.put("lang", "en");
                return Resp.json(200, o).header("Set-Cookie", "state=" + serialize(prefs) + "; Path=/");
            }
        }
        return Resp.json(401, springError(401, "Unauthorized", "/api/auth/login", "Bad credentials"));
    }

    static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static String sign(ObjectNode payload) throws Exception {
        String input = b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64(JSON.writeValueAsBytes(payload));
        return input + "." + b64(hmac(input));
    }

    private static byte[] hmac(String input) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(JWT_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return mac.doFinal(input.getBytes(StandardCharsets.US_ASCII));
    }

    private enum Verify { STRICT, ALG_NONE_NO_EXP, DECODE_ONLY }

    /** Returns the token's claims if accepted under the given (more or less broken) verification policy. */
    private static JsonNode claims(HttpExchange ex, Verify mode) {
        String authz = ex.getRequestHeaders().getFirst("Authorization");
        if (authz == null || !authz.regionMatches(true, 0, "Bearer ", 0, 7)) return null;
        String[] parts = authz.substring(7).trim().split("\\.", -1);
        if (parts.length != 3) return null;
        try {
            JsonNode header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
            JsonNode claims = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
            if (mode == Verify.DECODE_ONLY) return claims;
            String alg = header.path("alg").asText();
            if (mode == Verify.ALG_NONE_NO_EXP && alg.equalsIgnoreCase("none")) return claims;
            if (!alg.equals("HS256")) return null;
            byte[] expected = hmac(parts[0] + "." + parts[1]);
            if (!MessageDigest.isEqual(expected, Base64.getUrlDecoder().decode(parts[2]))) return null;
            if (mode == Verify.STRICT && claims.path("exp").asLong(0) < Instant.now().getEpochSecond()) return null;
            return claims;
        } catch (Exception e) {
            return null;
        }
    }

    private static ObjectNode userJson(User u) {
        ObjectNode o = JSON.createObjectNode();
        o.put("id", u.id).put("username", u.username).put("role", u.role).put("email", u.email);
        return o;
    }

    private static User byName(String n) {
        return USERS.stream().filter(u -> u.username.equals(n)).findFirst().orElse(null);
    }

    private Resp me(HttpExchange ex) {
        JsonNode c = claims(ex, Verify.ALG_NONE_NO_EXP);
        User u = c == null ? null : byName(c.path("sub").asText());
        if (u == null) return Resp.json(401, springError(401, "Unauthorized", "/api/me", null));
        ObjectNode o = userJson(u);
        o.put("plan", u.role.equals("admin") ? "enterprise" : "free");
        o.put("lastLogin", "2026-12-01T09:00:00Z");
        return Resp.json(200, o);
    }

    private Resp orders(HttpExchange ex) {
        JsonNode c = claims(ex, Verify.DECODE_ONLY);
        if (c == null) return Resp.json(401, springError(401, "Unauthorized", "/api/orders", null));
        int uid = c.path("uid").asInt();
        ObjectNode o = JSON.createObjectNode();
        o.put("customer", uid);
        var arr = o.putArray("orders");
        for (int i = 1; i <= 3; i++) {
            arr.addObject().put("id", uid * 1000 + i).put("total", 10.5 * i).put("status", i == 3 ? "shipped" : "delivered")
                    .put("address", "Lab street " + uid);
        }
        return Resp.json(200, o);
    }

    private Resp user(HttpExchange ex, String id) {
        if (claims(ex, Verify.STRICT) == null) return Resp.json(401, springError(401, "Unauthorized", "/api/users/" + id, null));
        for (User u : USERS) {
            if (String.valueOf(u.id).equals(id)) {
                ObjectNode o = userJson(u);
                o.put("phone", "+1-555-01" + u.id + u.id);
                o.put("address", u.id + " Lab street");
                return Resp.json(200, o);
            }
        }
        return Resp.json(404, springError(404, "Not Found", "/api/users/" + id, null));
    }

    // ------------------------------------------------------------------ items (safe) / products (SQLi)

    private Resp searchItems(String term) throws SQLException {
        try (PreparedStatement ps = db.prepareStatement("SELECT id, name FROM items WHERE name LIKE ? ORDER BY id")) {
            ps.setString(1, "%" + term + "%");
            ObjectNode o = JSON.createObjectNode();
            o.put("query", term);
            var arr = o.putArray("results");
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) arr.addObject().put("id", rs.getInt(1)).put("name", rs.getString(2));
            }
            return Resp.json(200, o);
        }
    }

    private Resp item(HttpExchange ex, String id) throws SQLException {
        JsonNode c = claims(ex, Verify.STRICT);
        if (c == null) return Resp.json(401, springError(401, "Unauthorized", "/api/items/" + id, null));
        if (!id.matches("\\d{1,9}")) return Resp.json(400, springError(400, "Bad Request", "/api/items/" + id, null));
        try (PreparedStatement ps = db.prepareStatement("SELECT id, name FROM items WHERE id = ? AND owner = ?")) {
            ps.setInt(1, Integer.parseInt(id));
            ps.setInt(2, c.path("uid").asInt());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return Resp.json(404, springError(404, "Not Found", "/api/items/" + id, null));
                ObjectNode o = JSON.createObjectNode();
                o.put("id", rs.getInt(1)).put("name", rs.getString(2)).put("owner", c.path("sub").asText());
                return Resp.json(200, o);
            }
        }
    }

    private Resp productsByCategory(String category, String path) {
        // VULNERABLE: string concatenation, and the database error is echoed (server.error.include-message=always)
        String sql = "SELECT id, name, price FROM products WHERE category = '" + category + "' ORDER BY id";
        try (Statement s = db.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            ObjectNode o = JSON.createObjectNode();
            o.put("category", category);
            var arr = o.putArray("products");
            while (rs.next()) arr.addObject().put("id", rs.getInt(1)).put("name", rs.getString(2)).put("price", rs.getDouble(3));
            return Resp.json(200, o);
        } catch (SQLException e) {
            return Resp.json(500, springError(500, "Internal Server Error", path, e.getMessage()));
        }
    }

    private Resp productById(String id, String path) {
        // VULNERABLE: numeric concatenation; errors are hidden behind a generic 500 (boolean-based only)
        String sql = "SELECT id, name, category, price FROM products WHERE id = " + id;
        try (Statement s = db.createStatement(); ResultSet rs = s.executeQuery(sql)) {
            if (!rs.next()) return Resp.json(404, springError(404, "Not Found", path, null));
            ObjectNode o = JSON.createObjectNode();
            o.put("id", rs.getInt(1)).put("name", rs.getString(2)).put("category", rs.getString(3)).put("price", rs.getDouble(4));
            o.put("description", "A fine " + rs.getString(2).toLowerCase() + " from the lab shop, in stock and ready to ship.");
            return Resp.json(200, o);
        } catch (SQLException e) {
            return Resp.json(500, springError(500, "Internal Server Error", path, null));
        }
    }

    // ------------------------------------------------------------------ deserialization

    static String serialize(Map<String, Object> m) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (ObjectOutputStream oo = new ObjectOutputStream(bo)) {
            oo.writeObject(new HashMap<>(m));
        }
        return Base64.getEncoder().encodeToString(bo.toByteArray());
    }

    private Resp preferences(String state, String path) {
        Map<?, ?> prefs = Map.of("theme", "light", "lang", "en");
        if (state != null && !state.isEmpty()) {
            try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(state)))) {
                // VULNERABLE pattern (client data into ObjectInputStream); the filter keeps the lab itself safe.
                in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("maxdepth=10;java.util.HashMap;java.util.Map$Entry;[Ljava.util.Map$Entry;;java.lang.String;java.lang.Number;java.lang.Integer;!*"));
                prefs = (Map<?, ?>) in.readObject();
            } catch (Exception e) {
                return Resp.json(500, springError(500, "Internal Server Error", path, e.toString()));
            }
        }
        ObjectNode o = JSON.createObjectNode();
        o.set("preferences", JSON.valueToTree(prefs));
        return Resp.json(200, o);
    }

    private Resp importData(String body, String path) {
        try {
            ImportRequest r = TYPED.readValue(body, ImportRequest.class);
            ObjectNode o = JSON.createObjectNode();
            o.put("imported", r.name).put("quantity", r.quantity);
            return Resp.json(200, o);
        } catch (InvalidTypeIdException e) {
            return Resp.json(400, springError(400, "Bad Request", path, e.getOriginalMessage()));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            if (e instanceof com.fasterxml.jackson.core.JsonParseException || e.getClass().getSimpleName().contains("EOF")) {
                // server.error.include-stacktrace=always → the servlet container prints the trace
                StringWriter sw = new StringWriter();
                e.printStackTrace(new PrintWriter(sw));
                return Resp.text(500, "text/plain", sw.toString());
            }
            return Resp.json(400, springError(400, "Bad Request", path, e.getOriginalMessage()));
        }
    }

    // ------------------------------------------------------------------ exposures

    private Resp exposures(String method, String path) {
        String self = base();
        return switch (path) {
            case "/actuator" -> Resp.json(200, "{\"_links\":{\"self\":{\"href\":\"" + self + "/actuator\",\"templated\":false},"
                    + "\"health\":{\"href\":\"" + self + "/actuator/health\",\"templated\":false},\"env\":{\"href\":\"" + self + "/actuator/env\",\"templated\":false}}}");
            case "/actuator/health" -> Resp.json(200, "{\"status\":\"UP\"}");
            case "/actuator/env" -> Resp.json(200, "{\"activeProfiles\":[\"dev\"],\"propertySources\":[{\"name\":\"server.ports\",\"properties\":"
                    + "{\"local.server.port\":{\"value\":" + port() + "}}},{\"name\":\"applicationConfig: [classpath:/application.yml]\",\"properties\":"
                    + "{\"spring.datasource.url\":{\"value\":\"jdbc:h2:mem:lab\"},\"spring.datasource.password\":{\"value\":\"******\"},"
                    + "\"jwt.secret\":{\"value\":\"******\"}}}]}");
            case "/.git/HEAD" -> Resp.text(200, "text/plain", "ref: refs/heads/main\n");
            case "/graphql" -> method.equals("POST")
                    ? Resp.json(200, "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"mutationType\":null,\"types\":["
                    + "{\"kind\":\"OBJECT\",\"name\":\"Query\",\"fields\":[{\"name\":\"product\"},{\"name\":\"users\"}]},"
                    + "{\"kind\":\"OBJECT\",\"name\":\"User\",\"fields\":[{\"name\":\"id\"},{\"name\":\"email\"},{\"name\":\"passwordHash\"}]}]}}}")
                    : Resp.json(405, springError(405, "Method Not Allowed", path, null));
            case "/v3/api-docs" -> Resp.json(200, "{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"Lab shop API\",\"version\":\"v0\"},"
                    + "\"paths\":{\"/api/products\":{\"get\":{\"parameters\":[{\"name\":\"category\",\"in\":\"query\"}]}}}}");
            default -> null;
        };
    }

    /** Runs the lab standalone: {@code java ... com.omniburp.lab.VulnLab [port]}. */
    public static void main(String[] args) throws Exception {
        VulnLab lab = new VulnLab(args.length > 0 ? Integer.parseInt(args[0]) : 18080);
        System.out.println("VulnLab listening on " + lab.base());
        Thread.currentThread().join();
    }
}
