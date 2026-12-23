package com.omniburp.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.flow.FlowGraphBuilder;
import com.omniburp.fuzz.FuzzJob;
import com.omniburp.fuzz.FuzzRequest;
import com.omniburp.fuzz.PayloadGenerator;
import com.omniburp.fuzz.PayloadSpec;
import com.omniburp.fuzz.Wordlists;
import com.omniburp.idor.IdorSession;
import com.omniburp.model.Endpoint;
import com.omniburp.openapi.OpenApiExporter;
import com.omniburp.settings.BurpProxyDetector;
import com.omniburp.decode.MagicDecoder;
import com.omniburp.decode.SerializedFormats;
import com.omniburp.decode.Transformer;
import com.omniburp.jwt.Jwt;
import com.omniburp.jwt.JwtAttacks;
import com.omniburp.jwt.JwtKeys;
import com.omniburp.model.Param;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.scan.Finding;
import com.omniburp.scan.ScanContext;
import com.omniburp.scan.ScanJob;
import com.omniburp.tools.ToolJob;
import com.omniburp.util.Json;
import com.omniburp.util.Text;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Loopback-only dashboard server. Static SPA assets are public; every /api route requires the
 * per-launch token (X-OmniBurp-Token header or ?t= query), and the Host header must be loopback
 * (defeats DNS rebinding).
 */
public class ApiServer {
    public static final String TOKEN_HEADER = "X-OmniBurp-Token";

    private final OmniBurpCore core;
    private final String token = Text.randomToken(16);
    private final List<Route> routes = new ArrayList<>();
    private HttpServer http;
    private ExecutorService executor;
    private int port = -1;

    @FunctionalInterface
    interface Handler {
        Object handle(Ctx c) throws Exception;
    }

    record Route(String method, Pattern pattern, Handler handler) {}

    public ApiServer(OmniBurpCore core) {
        this.core = core;
        registerRoutes();
    }

    public String token() {
        return token;
    }

    public int port() {
        return port;
    }

    public String url() {
        return "http://127.0.0.1:" + port + "/?t=" + token;
    }

    public synchronized String start(int preferredPort) throws IOException {
        InetAddress lo = InetAddress.getLoopbackAddress();
        IOException last = null;
        int[] candidates = preferredPort > 0 ? new int[]{preferredPort, 0} : new int[]{17860, 17861, 17862, 0};
        for (int p : candidates) {
            try {
                http = HttpServer.create(new InetSocketAddress(lo, p), 64);
                break;
            } catch (BindException e) {
                last = e;
            }
        }
        if (http == null) throw last != null ? last : new IOException("Could not bind dashboard port");
        AtomicInteger n = new AtomicInteger();
        executor = Executors.newFixedThreadPool(8, r -> {
            Thread t = new Thread(r, "omniburp-http-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        http.setExecutor(executor);
        http.createContext("/", this::dispatch);
        http.start();
        port = http.getAddress().getPort();
        return url();
    }

    public synchronized void stop() {
        if (http != null) {
            http.stop(0);
            http = null;
        }
        if (executor != null) executor.shutdownNow();
    }

    // ------------------------------------------------------------------ dispatch

    private void dispatch(HttpExchange ex) {
        Ctx c = new Ctx(ex);
        try {
            if (!hostAllowed(ex)) throw new HttpError(403, "Host not allowed");
            if (!c.path.startsWith("/api/")) {
                serveStatic(c);
                return;
            }
            if (!authorized(c)) throw new HttpError(401, "Missing or invalid token");
            for (Route r : routes) {
                if (!r.method.equals(c.method)) continue;
                Matcher m = r.pattern.matcher(c.path);
                if (!m.matches()) continue;
                String[] ps = new String[m.groupCount()];
                for (int i = 0; i < ps.length; i++) ps[i] = java.net.URLDecoder.decode(m.group(i + 1), StandardCharsets.UTF_8);
                c.params = ps;
                Object out = r.handler.handle(c);
                if (out != null) c.json(200, out);
                return;
            }
            throw new HttpError(404, "No route for " + c.method + " " + c.path);
        } catch (HttpError e) {
            error(c, e.status, e.getMessage());
        } catch (IllegalArgumentException e) {
            error(c, 400, e.getMessage());
        } catch (IllegalStateException e) {
            error(c, 409, e.getMessage());
        } catch (Throwable t) {
            core.log("Dashboard error on " + c.method + " " + c.path + ": " + t);
            error(c, 500, t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    private void error(Ctx c, int status, String msg) {
        try {
            c.json(status, Json.obj().put("error", msg == null ? "error" : msg));
        } catch (IOException ignored) {
            // client gone
        }
    }

    private boolean hostAllowed(HttpExchange ex) {
        String host = ex.getRequestHeaders().getFirst("Host");
        if (host == null) return false;
        String h = host.toLowerCase();
        return h.equals("127.0.0.1:" + port) || h.equals("localhost:" + port) || h.equals("[::1]:" + port);
    }

    private boolean authorized(Ctx c) {
        String t = c.ex.getRequestHeaders().getFirst(TOKEN_HEADER);
        if (t == null) t = c.q("t");
        if (t == null) return false;
        return MessageDigest.isEqual(t.getBytes(StandardCharsets.UTF_8), token.getBytes(StandardCharsets.UTF_8));
    }

    private static final Map<String, String> MIME = Map.of(
            "html", "text/html; charset=utf-8", "js", "application/javascript; charset=utf-8",
            "css", "text/css; charset=utf-8", "svg", "image/svg+xml", "json", "application/json",
            "woff2", "font/woff2", "png", "image/png", "ico", "image/x-icon", "map", "application/json");

    private void serveStatic(Ctx c) throws IOException {
        if (!c.method.equals("GET") && !c.method.equals("HEAD")) throw new HttpError(405, "Method not allowed");
        String p = c.path.equals("/") ? "/index.html" : c.path;
        if (p.contains("..") || p.contains("\\") || p.contains("//")) throw new HttpError(400, "Bad path");
        try (InputStream in = ApiServer.class.getResourceAsStream("/web" + p)) {
            if (in == null) throw new HttpError(404, "Not found");
            byte[] data = in.readAllBytes();
            String ext = p.substring(p.lastIndexOf('.') + 1).toLowerCase();
            if (p.equals("/index.html")) {
                c.ex.getResponseHeaders().set("Content-Security-Policy",
                        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
                c.ex.getResponseHeaders().set("X-Frame-Options", "DENY");
            }
            c.send(200, MIME.getOrDefault(ext, "application/octet-stream"), data);
        }
    }

    // ------------------------------------------------------------------ routes

    private void get(String re, Handler h) {
        routes.add(new Route("GET", Pattern.compile(re), h));
    }

    private void post(String re, Handler h) {
        routes.add(new Route("POST", Pattern.compile(re), h));
    }

    private void delete(String re, Handler h) {
        routes.add(new Route("DELETE", Pattern.compile(re), h));
    }

    private com.omniburp.ai.AiRun aiRun(Ctx c) {
        com.omniburp.ai.AiRun r = core.ai.get(c.param(0));
        if (r == null) throw new HttpError(404, "Unknown run");
        return r;
    }

    private void registerRoutes() {
        // ---- status / collection
        get("/api/health", c -> Json.obj().put("ok", true).put("name", com.omniburp.Version.NAME)
                .put("mode", core.mode).put("version", com.omniburp.Version.VERSION));
        get("/api/stats", c -> core.repo.stats());
        get("/api/endpoints", c -> {
            List<Endpoint> eps = core.repo.endpoints();
            ObjectNode o = Json.obj();
            o.put("version", core.repo.version());
            o.set("items", Json.valueToTree(eps));
            return o;
        });
        get("/api/endpoints/([^/]+)", c -> {
            Endpoint e = core.repo.get(c.param(0));
            if (e == null) throw new HttpError(404, "Unknown endpoint");
            return e;
        });
        get("/api/endpoints/([^/]+)/insertion-points", c -> core.fuzz.insertionPoints(c.param(0)));
        post("/api/endpoints/([^/]+)/preview", c -> {
            List<String> keys = new ArrayList<>();
            for (JsonNode k : c.json().path("points")) keys.add(k.asText());
            return Json.obj().put("template", core.fuzz.preview(c.param(0), keys));
        });
        post("/api/collect/clear", c -> {
            core.repo.clear();
            return Json.obj().put("ok", true);
        });

        post("/api/collect/import", c -> {
            if (core.historyImport == null) throw new IllegalStateException("The proxy history is only available inside Burp Suite");
            core.historyImport.run();
            return Json.obj().put("ok", true);
        });

        // ---- export
        get("/api/openapi\\.(yaml|json)", c -> {
            Set<String> ids = null;
            String idq = c.q("ids");
            if (idq != null && !idq.isBlank()) ids = new HashSet<>(Arrays.asList(idq.split(",")));
            ObjectNode doc = OpenApiExporter.build(core.repo.endpoints(), new OpenApiExporter.Options(c.q("host"), ids, c.q("title")));
            boolean yaml = c.param(0).equals("yaml");
            String body = yaml ? OpenApiExporter.toYaml(doc) : OpenApiExporter.toJson(doc);
            if (c.q("download") != null) {
                String name = "openapi" + (c.q("host") != null && !c.q("host").isBlank() ? "-" + c.q("host").replaceAll("[^A-Za-z0-9.-]", "_") : "") + (yaml ? ".yaml" : ".json");
                c.ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + name + "\"");
            }
            c.send(200, yaml ? "application/yaml; charset=utf-8" : "application/json; charset=utf-8", body.getBytes(StandardCharsets.UTF_8));
            return null;
        });

        // ---- settings (global, shared by all engines)
        get("/api/settings", c -> settingsView());
        post("/api/settings", c -> {
            core.settings.update(c.json());
            return settingsView();
        });
        post("/api/settings/detect-proxy", c -> detectProxy(c));
        get("/api/settings/tools", c -> core.toolchain.status());
        post("/api/settings/install/([a-z]+)", c -> core.toolchain.install(c.param(0)).summary());
        get("/api/settings/install/jobs", c -> core.toolchain.installs().summaries());
        get("/api/settings/install/jobs/([^/]+)", c -> {
            ToolJob j = core.toolchain.installs().get(c.param(0));
            if (j == null) throw new HttpError(404, "Unknown job");
            return j.full();
        });
        // legacy aliases kept for the fuzzer view
        get("/api/fuzz/settings", c -> settingsView());
        post("/api/fuzz/settings", c -> {
            core.settings.update(c.json());
            return settingsView();
        });
        post("/api/fuzz/detect-proxy", this::detectProxy);

        // ---- fuzzing
        get("/api/fuzz/wordlists", c -> Wordlists.describe());
        post("/api/payloads/preview", c -> {
            PayloadSpec spec = c.json(PayloadSpec.class);
            List<String> p = PayloadGenerator.generate(spec);
            ObjectNode o = Json.obj();
            o.put("count", p.size());
            o.set("sample", Json.valueToTree(p.subList(0, Math.min(50, p.size()))));
            return o;
        });
        get("/api/fuzz/smart/sets", c -> com.omniburp.fuzz.SmartPayloads.describe());
        post("/api/fuzz/smart/preview", c -> {
            JsonNode b = c.json();
            Set<String> keys = new HashSet<>();
            b.path("points").forEach(n -> keys.add(n.asText()));
            List<String> sets = new ArrayList<>();
            b.path("sets").forEach(n -> sets.add(n.asText()));
            ArrayNode out = Json.arr();
            for (var p : core.fuzz.insertionPoints(b.path("endpointId").asText())) {
                if (!keys.contains(p.key)) continue;
                var probes = com.omniburp.fuzz.SmartPayloads.build(p, sets, core.repo);
                ObjectNode o = out.addObject().put("point", p.label()).put("count", probes.size());
                o.set("sets", Json.valueToTree(sets.isEmpty() ? com.omniburp.fuzz.SmartPayloads.choose(p) : sets));
                o.set("sample", Json.valueToTree(probes.stream().limit(12).map(x -> Text.truncate(x.value(), 80)).toList()));
            }
            return out;
        });
        get("/api/fuzz/jobs/([^/]+)/analysis", c -> {
            FuzzJob j = core.fuzz.get(c.param(0));
            if (j == null) throw new HttpError(404, "Unknown job");
            return com.omniburp.fuzz.FuzzAnalyzer.report(j, Math.max(1, Math.min(200, c.qi("limit", 30))));
        });
        post("/api/fuzz/jobs", c -> {
            FuzzRequest req = c.json(FuzzRequest.class);
            List<FuzzJob> jobs = core.fuzz.submit(req);
            ArrayNode a = Json.arr();
            for (FuzzJob j : jobs) a.add(j.summary());
            return Json.obj().set("jobs", a);
        });
        get("/api/fuzz/jobs", c -> core.fuzz.summaries());
        post("/api/fuzz/jobs/clear", c -> {
            core.fuzz.clearFinished();
            return Json.obj().put("ok", true);
        });
        get("/api/fuzz/jobs/([^/]+)", c -> {
            FuzzJob j = core.fuzz.get(c.param(0));
            if (j == null) throw new HttpError(404, "Unknown job");
            return j.view(!"1".equals(c.q("all")), c.q("q"), Math.max(1, Math.min(5000, c.qi("limit", 500))));
        });
        get("/api/fuzz/jobs/([^/]+)/results/(\\d+)", c -> core.fuzz.detail(c.param(0), Integer.parseInt(c.param(1))));
        post("/api/fuzz/jobs/([^/]+)/cancel", c -> Json.obj().put("ok", core.fuzz.cancel(c.param(0))));

        // ---- AI orchestrator
        get("/api/ai/providers", c -> core.ai.providers("1".equals(c.q("refresh"))));
        post("/api/ai/runs", c -> core.ai.view(core.ai.submit(c.json()), 0));
        get("/api/ai/runs", c -> core.ai.summaries());
        get("/api/ai/runs/([^/]+)", c -> core.ai.view(aiRun(c), c.qi("since", 0)));
        get("/api/ai/runs/([^/]+)/findings/([^/]+)", c -> {
            Finding f = aiRun(c).finding(c.param(1));
            if (f == null) throw new HttpError(404, "Unknown finding");
            return f;
        });
        post("/api/ai/runs/([^/]+)/cancel", c -> Json.obj().put("ok", core.ai.cancel(c.param(0))));
        post("/api/ai/clear", c -> {
            core.ai.clearFinished();
            return Json.obj().put("ok", true);
        });

        // ---- IDOR / sessions
        get("/api/rbac/sessions", c -> core.idor.sessions());
        post("/api/rbac/sessions", c -> {
            JsonNode b = c.json();
            IdorSession s = new IdorSession();
            s.id = b.path("id").asText(null);
            s.name = b.path("name").asText("");
            s.privilege = b.path("privilege").asInt(1);
            s.notes = b.path("notes").asText(null);
            if (b.has("headersText")) s.headers = IdorSession.parseHeaders(b.path("headersText").asText());
            else if (b.has("headers")) s.headers = Json.MAPPER.convertValue(b.get("headers"),
                    Json.MAPPER.getTypeFactory().constructCollectionType(List.class, com.omniburp.model.Header.class));
            return core.idor.saveSession(s);
        });
        delete("/api/rbac/sessions/([^/]+)", c -> Json.obj().put("ok", core.idor.deleteSession(c.param(0))));
        post("/api/rbac/sessions/([^/]+)/delete", c -> Json.obj().put("ok", core.idor.deleteSession(c.param(0))));

        // ---- flow
        get("/api/flow/graph", c -> {
            FlowGraphBuilder.Options o = new FlowGraphBuilder.Options();
            o.host = c.q("host");
            o.endpointId = c.q("endpointId");
            o.depth = Math.max(1, Math.min(5, c.qi("depth", 2)));
            o.windowMs = Math.max(0, c.qi("windowMs", 3000));
            o.minCount = Math.max(1, c.qi("minCount", 1));
            o.maxNodes = Math.max(10, Math.min(2000, c.qi("maxNodes", 400)));
            return FlowGraphBuilder.build(core.repo.calls(), core.repo.endpoints(), o);
        });

        // ---- scanner (pluggable checks)
        get("/api/scan/checks", c -> core.scans.catalog());
        post("/api/scan/applicability", c -> {
            List<String> ids = new ArrayList<>();
            c.json().path("endpointIds").forEach(n -> ids.add(n.asText()));
            return core.scans.applicability(ids);
        });
        post("/api/scan/jobs", c -> core.scans.submit(c.json()).summary());
        get("/api/scan/jobs", c -> core.scans.summaries());
        post("/api/scan/jobs/clear", c -> {
            core.scans.clearFinished();
            return Json.obj().put("ok", true);
        });
        get("/api/scan/jobs/([^/]+)", c -> scanJob(c.param(0)).full(c.q("severity"), c.q("check"), c.q("q")));
        get("/api/scan/jobs/([^/]+)/findings/([^/]+)", c -> {
            Finding f = scanJob(c.param(0)).finding(c.param(1));
            if (f == null) throw new HttpError(404, "Unknown finding");
            return f;
        });
        post("/api/scan/jobs/([^/]+)/cancel", c -> Json.obj().put("ok", core.scans.cancel(c.param(0))));

        // ---- JWT
        get("/api/jwt/tokens", c -> core.repo.tokens());
        post("/api/jwt/decode", c -> Jwt.view(c.json().path("token").asText()));
        post("/api/jwt/sign", c -> {
            JsonNode b = c.json();
            String key = b.path("key").asText("");
            boolean b64 = b.path("secretBase64").asBoolean(false);
            String token = b.has("headerText")
                    ? Jwt.signRaw(withAlg(b.path("headerText").asText(), b.path("alg").asText(null)), b.path("payloadText").asText(), key, b64)
                    : Jwt.sign(b.path("header"), b.path("payload"), b.path("alg").asText(null), key, b64);
            return Json.obj().put("token", token).set("view", Jwt.view(token));
        });
        post("/api/jwt/verify", c -> {
            JsonNode b = c.json();
            return Json.obj().put("valid", Jwt.verify(b.path("token").asText(), b.path("key").asText(""), b.path("secretBase64").asBoolean(false)));
        });
        post("/api/jwt/crack", c -> {
            JsonNode b = c.json();
            long t0 = System.currentTimeMillis();
            var words = JwtAttacks.candidates(b.path("words").asText(""));
            String secret = Jwt.crack(b.path("token").asText(), words, 500_000);
            ObjectNode o = Json.obj().put("found", secret != null).put("tried", words.size()).put("ms", System.currentTimeMillis() - t0);
            if (secret != null) o.put("secret", secret);
            return o;
        });
        post("/api/jwt/keygen", c -> JwtKeys.generate(c.json().path("type").asText("rsa")));
        post("/api/jwt/attacks", c -> JwtAttacks.variants(c.json().path("token").asText(), c.json().path("publicKey").asText("")));
        post("/api/jwt/replay", c -> jwtReplay(c.json()));

        // ---- decoder
        post("/api/decode/magic", c -> MagicDecoder.decode(c.json().path("input").asText("")).toJson());
        post("/api/decode/transform", c -> {
            List<String> ops = new ArrayList<>();
            c.json().path("ops").forEach(n -> ops.add(n.asText()));
            return Transformer.apply(c.json().path("input").asText(""), ops);
        });
        get("/api/decode/ops", c -> Json.valueToTree(Transformer.OPS));
        get("/api/endpoints/([^/]+)/decoded", c -> decodedParams(c.param(0)));
    }

    private ScanJob scanJob(String id) {
        ScanJob j = core.scans.get(id);
        if (j == null) throw new HttpError(404, "Unknown scan");
        return j;
    }

    private static String withAlg(String headerText, String alg) {
        if (alg == null || alg.isBlank()) return headerText;
        JsonNode h = Json.tryTree(headerText);
        if (!(h instanceof ObjectNode ho)) throw new IllegalArgumentException("Header must be a JSON object");
        if (alg.equals(ho.path("alg").asText())) return headerText;
        ho.put("alg", alg);
        return Json.write(ho);
    }

    /** Replays an endpoint's captured request with its JWT replaced by {@code token}. */
    private ObjectNode jwtReplay(JsonNode b) throws Exception {
        Endpoint e = core.repo.get(b.path("endpointId").asText());
        if (e == null || e.latest() == null) throw new HttpError(404, "Unknown endpoint");
        String raw = e.latest().request;
        String original = b.path("original").asText("");
        if (original.isEmpty()) {
            Matcher m = Jwt.TOKEN.matcher(raw);
            if (!m.find()) throw new IllegalArgumentException("The captured request carries no JWT");
            original = m.group();
        } else if (!raw.contains(original)) {
            throw new IllegalArgumentException("The original token is not in the captured request");
        }
        RawRequest r = RawRequest.parse(raw.replace(original, b.path("token").asText()));
        r.version = "HTTP/1.1";
        r.setHeader(com.omniburp.collect.ApiRepository.TOOL_HEADER, "jwt");
        String sent = r.toRaw();
        long t0 = System.currentTimeMillis();
        RawResponse resp = core.sender.send(ScanContext.target(e), sent);
        ObjectNode o = Json.obj();
        o.put("status", resp.status);
        o.put("ms", System.currentTimeMillis() - t0);
        o.put("request", sent);
        o.put("response", Text.truncate(resp.toRaw(), 200_000));
        o.put("originalStatus", e.latest().status);
        return o;
    }

    /** Smart-decoded parameter examples, cookies and auth headers of an endpoint. */
    private ArrayNode decodedParams(String id) {
        Endpoint e = core.repo.get(id);
        if (e == null) throw new HttpError(404, "Unknown endpoint");
        ArrayNode out = Json.arr();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Param p : e.params.values()) {
            for (String v : p.examples) addDecoded(out, seen, p.location.name().toLowerCase() + ":" + p.name, v);
        }
        if (e.latest() != null) {
            RawRequest r = RawRequest.parse(e.latest().request);
            for (var h : r.headers) {
                if (com.omniburp.collect.AuthDetector.isAuthHeader(h.name) && !h.name.equalsIgnoreCase("Cookie")) {
                    String v = h.value.replaceFirst("(?i)^(Bearer|Basic|Token)\\s+", "");
                    addDecoded(out, seen, "header:" + h.name, v);
                }
            }
        }
        return out;
    }

    private static void addDecoded(ArrayNode out, java.util.Set<String> seen, String where, String value) {
        if (value == null || value.length() < 6 || !seen.add(where + "=" + value)) return;
        MagicDecoder.Result r = MagicDecoder.decode(value, 8);
        SerializedFormats.Detection d = SerializedFormats.detect(value);
        if (!r.decoded() && d == null) return;
        ObjectNode o = r.toJson();
        o.put("where", where);
        if (d != null) o.put("serialized", d.format() + " (" + d.encoding() + ")");
        out.add(o);
    }

    private ObjectNode settingsView() {
        ObjectNode o = core.settings.toJson();
        o.put("proxyUrl", core.settings.proxyUrl());
        return o;
    }

    private Object detectProxy(Ctx c) {
        BurpProxyDetector.Result r = core.proxyDetector.detect();
        ObjectNode o = (ObjectNode) Json.valueToTree(r);
        if (r.port != null && !"false".equals(c.q("apply"))) {
            ObjectNode patch = Json.obj();
            patch.put("proxyPort", r.port);
            patch.put("proxyHost", r.host);
            core.settings.update(patch);
            o.put("applied", true);
        } else {
            o.put("applied", false);
        }
        o.set("settings", settingsView());
        return o;
    }
}
