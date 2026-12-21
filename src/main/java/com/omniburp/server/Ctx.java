package com.omniburp.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.util.Json;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/** Request context handed to route handlers. */
public class Ctx {
    private static final int MAX_BODY = 8 * 1024 * 1024;

    public final HttpExchange ex;
    public final String method;
    public final String path;
    public final Map<String, String> query;
    public String[] params = new String[0];
    private String body;

    public Ctx(HttpExchange ex) {
        this.ex = ex;
        this.method = ex.getRequestMethod().toUpperCase();
        this.path = ex.getRequestURI().getRawPath();
        this.query = parseQuery(ex.getRequestURI().getRawQuery());
    }

    public String param(int i) {
        return i < params.length ? params[i] : null;
    }

    public String q(String name) {
        return query.get(name);
    }

    public String q(String name, String def) {
        String v = query.get(name);
        return v == null || v.isEmpty() ? def : v;
    }

    public int qi(String name, int def) {
        try {
            return Integer.parseInt(query.getOrDefault(name, ""));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    public String body() throws IOException {
        if (body == null) {
            try (InputStream in = ex.getRequestBody()) {
                byte[] b = in.readNBytes(MAX_BODY + 1);
                if (b.length > MAX_BODY) throw new HttpError(413, "Request body too large");
                body = new String(b, StandardCharsets.UTF_8);
            }
        }
        return body;
    }

    public JsonNode json() throws IOException {
        try {
            return Json.tree(body());
        } catch (IllegalArgumentException e) {
            throw new HttpError(400, e.getMessage());
        }
    }

    public <T> T json(Class<T> type) throws IOException {
        String b = body();
        if (b == null || b.isBlank()) b = "{}";
        try {
            return Json.read(b, type);
        } catch (IllegalArgumentException e) {
            throw new HttpError(400, e.getMessage());
        }
    }

    public void send(int status, String contentType, byte[] data) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        ex.sendResponseHeaders(status, data.length == 0 ? -1 : data.length);
        if (data.length > 0) {
            try (OutputStream out = ex.getResponseBody()) {
                out.write(data);
            }
        } else {
            ex.close();
        }
    }

    public void json(int status, Object o) throws IOException {
        String s = o instanceof String str ? str : Json.write(o);
        send(status, "application/json; charset=utf-8", s.getBytes(StandardCharsets.UTF_8));
    }

    static Map<String, String> parseQuery(String raw) {
        Map<String, String> m = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) return m;
        for (String part : raw.split("&")) {
            int eq = part.indexOf('=');
            String k = eq < 0 ? part : part.substring(0, eq);
            String v = eq < 0 ? "" : part.substring(eq + 1);
            m.put(java.net.URLDecoder.decode(k, StandardCharsets.UTF_8), java.net.URLDecoder.decode(v, StandardCharsets.UTF_8));
        }
        return m;
    }
}
