package com.omniburp;

import com.sun.net.httpserver.HttpServer;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** Minimal absolute-URI HTTP forward proxy standing in for Burp's proxy listener in tests. */
public final class TestProxy implements AutoCloseable {
    private final HttpServer server;
    public final AtomicInteger requests = new AtomicInteger();

    public TestProxy() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 64);
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        server.createContext("/", ex -> {
            requests.incrementAndGet();
            try {
                URI uri = ex.getRequestURI();
                if (uri.getHost() == null) {
                    // origin-form request addressed to the proxy itself (like Burp's welcome page): answer locally
                    byte[] page = "<html><body>Test proxy</body></html>".getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(200, page.length);
                    try (OutputStream o = ex.getResponseBody()) {
                        o.write(page);
                    }
                    return;
                }
                HttpRequest.Builder b = HttpRequest.newBuilder(uri).method(ex.getRequestMethod(),
                        HttpRequest.BodyPublishers.ofByteArray(ex.getRequestBody().readAllBytes()));
                ex.getRequestHeaders().forEach((k, vs) -> {
                    if (!Set.of("host", "connection", "content-length", "proxy-connection", "keep-alive", "upgrade").contains(k.toLowerCase())) {
                        vs.forEach(v -> {
                            try {
                                b.header(k, v);
                            } catch (IllegalArgumentException ignored) {
                                // restricted header
                            }
                        });
                    }
                });
                HttpResponse<byte[]> resp = client.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
                resp.headers().map().forEach((k, vs) -> {
                    if (!k.equalsIgnoreCase("content-length") && !k.startsWith(":")) ex.getResponseHeaders().put(k, vs);
                });
                ex.sendResponseHeaders(resp.statusCode(), resp.body().length == 0 ? -1 : resp.body().length);
                try (OutputStream o = ex.getResponseBody()) {
                    o.write(resp.body());
                }
            } catch (Exception e) {
                byte[] m = ("proxy error " + e).getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(502, m.length);
                try (OutputStream o = ex.getResponseBody()) {
                    o.write(m);
                }
            }
        });
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(16, r -> {
            Thread t = new Thread(r, "test-proxy");
            t.setDaemon(true);
            return t;
        }));
        server.start();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
