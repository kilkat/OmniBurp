package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.Version;
import com.omniburp.util.Json;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

/**
 * Model Context Protocol endpoint (streamable HTTP, JSON responses) on its own loopback port. Every AI run has its own bearer
 * token, valid only while the run is active, which also selects the limits that apply to its calls.
 */
final class McpServer {
    private static final List<String> VERSIONS = List.of("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05");
    private static final int MAX_REQUEST = 4 * 1024 * 1024;

    private final AiTools tools;
    private final Supplier<Collection<AiRun>> runs;
    private HttpServer http;
    private ExecutorService pool;

    McpServer(AiTools tools, Supplier<Collection<AiRun>> runs) {
        this.tools = tools;
        this.runs = runs;
    }

    synchronized String url() throws IOException {
        if (http == null) {
            http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 32);
            pool = Executors.newCachedThreadPool(r -> {
                Thread t = new Thread(r, "omniburp-mcp");
                t.setDaemon(true);
                return t;
            });
            http.setExecutor(pool);
            http.createContext("/mcp", this::handle);
            http.start();
        }
        return "http://127.0.0.1:" + http.getAddress().getPort() + "/mcp";
    }

    synchronized void stop() {
        if (http != null) http.stop(0);
        if (pool != null) pool.shutdownNow();
        http = null;
    }

    private AiRun authenticate(HttpExchange ex) {
        String h = ex.getRequestHeaders().getFirst("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return null;
        byte[] given = h.substring(7).trim().getBytes(StandardCharsets.UTF_8);
        for (AiRun r : runs.get()) {
            if (r.status.equals("running") && MessageDigest.isEqual(given, r.token.getBytes(StandardCharsets.UTF_8))) return r;
        }
        return null;
    }

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            String host = String.valueOf(ex.getRequestHeaders().getFirst("Host"));
            // browsers always send Origin on POST; none has any business here
            if (!host.matches("(127\\.0\\.0\\.1|localhost):\\d+") || ex.getRequestHeaders().containsKey("Origin")) {
                send(ex, 403, null);
                return;
            }
            AiRun run = authenticate(ex);
            if (run == null) {
                send(ex, 401, null);
                return;
            }
            if (!ex.getRequestMethod().equals("POST")) {
                ex.getResponseHeaders().set("Allow", "POST");
                send(ex, 405, null);
                return;
            }
            byte[] body = ex.getRequestBody().readNBytes(MAX_REQUEST + 1);
            JsonNode req = body.length > MAX_REQUEST ? null : Json.tryTree(new String(body, StandardCharsets.UTF_8));
            if (req == null || !req.isObject()) {
                send(ex, 400, error(null, -32700, "Parse error"));
                return;
            }
            if (!req.hasNonNull("id")) {
                send(ex, 202, null);   // notification
                return;
            }
            send(ex, 200, dispatch(run, req));
        }
    }

    private ObjectNode dispatch(AiRun run, JsonNode req) {
        JsonNode id = req.get("id"), params = req.path("params");
        ObjectNode result = Json.obj();
        switch (req.path("method").asText()) {
            case "initialize" -> {
                String v = params.path("protocolVersion").asText();
                result.put("protocolVersion", VERSIONS.contains(v) ? v : VERSIONS.get(1));
                result.putObject("capabilities").putObject("tools");
                result.putObject("serverInfo").put("name", "omniburp").put("version", Version.VERSION);
                result.put("instructions", "Security testing tools for the endpoints captured by OmniBurp. Every call is limited to the operator's selected targets.");
            }
            case "ping" -> { }
            case "tools/list" -> result.set("tools", tools.describe(run));
            case "tools/call" -> {
                String text;
                boolean failed = false;
                try {
                    text = tools.call(run, params.path("name").asText(), params.path("arguments"));
                } catch (Exception e) {
                    failed = true;
                    text = e instanceof IllegalArgumentException || e instanceof IllegalStateException ? e.getMessage() : e.getClass().getSimpleName() + ": " + e.getMessage();
                }
                result.putArray("content").addObject().put("type", "text").put("text", text);
                result.put("isError", failed);
            }
            default -> {
                return error(id, -32601, "Method not found: " + req.path("method").asText());
            }
        }
        ObjectNode o = Json.obj().put("jsonrpc", "2.0");
        o.set("id", id);
        o.set("result", result);
        return o;
    }

    private static ObjectNode error(JsonNode id, int code, String msg) {
        ObjectNode o = Json.obj().put("jsonrpc", "2.0");
        o.set("id", id);
        o.putObject("error").put("code", code).put("message", msg);
        return o;
    }

    private static void send(HttpExchange ex, int status, ObjectNode body) throws IOException {
        if (body == null) {
            ex.sendResponseHeaders(status, -1);
            return;
        }
        byte[] b = Json.write(body).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
    }
}
