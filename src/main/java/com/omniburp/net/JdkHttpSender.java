package com.omniburp.net;

import com.omniburp.model.Header;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/** JDK HttpClient based sender (tests / DevServer). Optionally routes through a proxy. */
public class JdkHttpSender implements HttpSender, WsExchange.Connector {
    private static final Set<String> RESTRICTED = Set.of(
            "host", "connection", "content-length", "expect", "upgrade", "te", "trailer",
            "transfer-encoding", "keep-alive", "proxy-connection", "http2-settings");

    private final Supplier<InetSocketAddress> proxy;
    private volatile HttpClient client;
    private volatile InetSocketAddress clientProxy;

    public JdkHttpSender() {
        this(() -> null);
    }

    public JdkHttpSender(Supplier<InetSocketAddress> proxy) {
        this.proxy = proxy;
    }

    private synchronized HttpClient client() throws Exception {
        InetSocketAddress p = proxy.get();
        if (client == null || !java.util.Objects.equals(p, clientProxy)) {
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            HttpClient.Builder b = HttpClient.newBuilder()
                    .sslContext(ssl)
                    .connectTimeout(Duration.ofSeconds(10))
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .version(HttpClient.Version.HTTP_1_1);
            if (p != null) b.proxy(ProxySelector.of(p));
            client = b.build();
            clientProxy = p;
        }
        return client;
    }

    @Override
    public RawResponse send(Target target, String rawRequest) throws Exception {
        RawRequest req = RawRequest.parse(rawRequest);
        URI uri = URI.create(target.baseUrl() + req.target);
        HttpRequest.Builder b = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(20));
        for (Header h : req.headers) {
            if (RESTRICTED.contains(h.name.toLowerCase(Locale.ROOT))) continue;
            try {
                b.header(h.name, h.value);
            } catch (IllegalArgumentException ignored) {
                // header not permitted by the JDK client
            }
        }
        boolean hasBody = req.body != null && !req.body.isEmpty();
        b.method(req.method, hasBody ? HttpRequest.BodyPublishers.ofString(req.body) : HttpRequest.BodyPublishers.noBody());
        long t0 = System.nanoTime();
        HttpResponse<String> resp = client().send(b.build(), HttpResponse.BodyHandlers.ofString());
        RawResponse out = new RawResponse();
        out.durationMs = (System.nanoTime() - t0) / 1_000_000;
        out.status = resp.statusCode();
        resp.headers().map().forEach((k, vs) -> {
            if (k.startsWith(":")) return;
            for (String v : vs) out.headers.add(new Header(k, v));
        });
        out.body = resp.body();
        return out;
    }

    @Override
    public WsExchange.Socket open(Target target, RawRequest upgrade, LinkedBlockingQueue<String> inbox) throws Exception {
        URI uri = URI.create(target.baseUrl().replaceFirst("^http", "ws") + upgrade.target);
        WebSocket.Builder b = client().newWebSocketBuilder().connectTimeout(Duration.ofSeconds(10));
        for (Header h : upgrade.headers) {
            String n = h.name.toLowerCase(Locale.ROOT);
            if (n.equals("sec-websocket-protocol")) {
                String[] p = h.value.split("\\s*,\\s*");
                b.subprotocols(p[0], java.util.Arrays.copyOfRange(p, 1, p.length));
                continue;
            }
            if (RESTRICTED.contains(n) || n.startsWith("sec-websocket")) continue;
            try {
                b.header(h.name, h.value);
            } catch (IllegalArgumentException ignored) {
                // header not permitted by the JDK client
            }
        }
        WebSocket ws;
        try {
            ws = b.buildAsync(uri, new WebSocket.Listener() {
                private final StringBuilder part = new StringBuilder();

                @Override
                public CompletionStage<?> onText(WebSocket s, CharSequence data, boolean last) {
                    part.append(data);
                    if (last) {
                        inbox.offer(part.toString());
                        part.setLength(0);
                    }
                    s.request(1);
                    return null;
                }
            }).get(15, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof WebSocketHandshakeException h) {
                RawResponse r = new RawResponse();
                r.status = h.getResponse().statusCode();
                h.getResponse().headers().map().forEach((k, vs) -> vs.forEach(v -> r.headers.add(new Header(k, v))));
                throw new WsExchange.Refused(r);
            }
            throw e.getCause() instanceof Exception c ? c : e;
        }
        return new WsExchange.Socket() {
            @Override
            public void send(String text) throws Exception {
                ws.sendText(text, true).get(10, TimeUnit.SECONDS);
            }

            @Override
            public void close() {
                ws.abort();
            }
        };
    }

    public static List<String> restrictedHeaders() {
        return List.copyOf(RESTRICTED);
    }
}
