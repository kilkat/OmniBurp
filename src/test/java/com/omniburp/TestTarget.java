package com.omniburp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * Deliberately vulnerable local target used by the e2e tests:
 * <ul>
 *   <li>/api/users/{id} – returns any user to any logged-in session (horizontal IDOR)</li>
 *   <li>/api/admin/stats – returns admin data to anyone (vertical escalation)</li>
 *   <li>/api/private – 401 without a session cookie</li>
 *   <li>/api/items?id=N – 200 for ids 1..5, 404 otherwise (fuzz target)</li>
 * </ul>
 */
public final class TestTarget implements AutoCloseable {
    private final HttpServer server;

    public TestTarget() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 32);
        server.createContext("/", this::handle);
        server.start();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    public String base() {
        return "http://127.0.0.1:" + port();
    }

    private void handle(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        String query = ex.getRequestURI().getQuery();
        String cookie = ex.getRequestHeaders().getFirst("Cookie");
        boolean loggedIn = cookie != null && cookie.contains("session=");
        int status;
        String body;
        if (path.startsWith("/api/users/")) {
            String id = path.substring("/api/users/".length());
            if (!loggedIn) {
                status = 401;
                body = "{\"error\":\"login required\"}";
            } else {
                status = 200;
                body = "{\"id\":" + id + ",\"name\":\"user" + id + "\",\"email\":\"user" + id + "@example.test\",\"address\":\"Main street " + id + "\"}";
            }
        } else if (path.equals("/api/admin/stats")) {
            status = 200;
            body = "{\"users\":1337,\"revenue\":99999,\"secret\":\"admin-only-data\",\"nodes\":[\"a\",\"b\",\"c\"]}";
        } else if (path.equals("/api/private")) {
            status = loggedIn ? 200 : 401;
            body = loggedIn ? "{\"private\":true,\"owner\":\"" + cookie + "\"}" : "{\"error\":\"unauthorized\"}";
        } else if (path.equals("/api/items")) {
            String id = query != null && query.startsWith("id=") ? query.substring(3) : "";
            boolean ok = id.matches("[1-5]");
            status = ok ? 200 : 404;
            body = ok ? "{\"item\":" + id + ",\"name\":\"widget-" + id + "\",\"email\":\"owner" + id + "@example.test\"}" : "{\"error\":\"not found\"}";
        } else {
            status = 404;
            body = "{\"error\":\"no route\"}";
        }
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(b);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
