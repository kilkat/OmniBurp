package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.websocket.Direction;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Burp-facing collector, driven through stand-ins for the Montoya interfaces it uses. */
class TrafficCollectorTest {
    private final ApiRepository repo = new ApiRepository();
    private final List<ProxyHttpRequestResponse> history = new ArrayList<>();
    private final List<ProxyWebSocketMessage> wsHistory = new ArrayList<>();
    private String include = "{\"enabled\":true,\"prefix\":\"https://shop.test\"}";
    private TrafficCollector collector;

    /** An interface stand-in: listed methods answer, everything else returns null / 0 / false. */
    @SuppressWarnings("unchecked")
    private static <T> T mock(Class<T> type, Map<String, Function<Object[], Object>> methods) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p, m, args) -> {
            Function<Object[], Object> f = methods.get(m.getName());
            if (f != null) return f.apply(args);
            if (m.getName().equals("toString")) return type.getSimpleName();
            if (m.getName().equals("hashCode")) return System.identityHashCode(p);
            if (m.getName().equals("equals")) return p == args[0];
            Class<?> r = m.getReturnType();
            return r == boolean.class ? false : r == int.class ? (Object) 0 : r == short.class ? (Object) (short) 0 : r == long.class ? (Object) 0L : null;
        });
    }

    private static ByteArray bytes(byte[] b) {
        return mock(ByteArray.class, Map.of("getBytes", a -> b, "length", a -> b.length));
    }

    private static List<HttpHeader> headers(String... kv) {
        List<HttpHeader> l = new ArrayList<>();
        for (int i = 0; i < kv.length; i += 2) {
            String k = kv[i], v = kv[i + 1];
            l.add(mock(HttpHeader.class, Map.of("name", a -> k, "value", a -> v)));
        }
        return l;
    }

    private static String value(List<HttpHeader> h, Object name) {
        return h.stream().filter(x -> x.name().equalsIgnoreCase(String.valueOf(name))).map(HttpHeader::value).findFirst().orElse(null);
    }

    private static <T extends HttpRequest> T request(Class<T> type, int id, String method, String host, String path, String body, String... kv) {
        HttpService svc = mock(HttpService.class, Map.of("host", a -> host, "port", a -> 443, "secure", a -> true));
        List<HttpHeader> h = headers(kv);
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("httpService", a -> svc);
        m.put("method", a -> method);
        m.put("path", a -> path);
        m.put("url", a -> "https://" + host + path);
        m.put("httpVersion", a -> "HTTP/2");
        m.put("headers", a -> h);
        m.put("headerValue", a -> value(h, a[0]));
        m.put("body", a -> bytes(body.getBytes(StandardCharsets.UTF_8)));
        m.put("messageId", a -> id);
        return mock(type, m);
    }

    private static <T extends HttpResponse> T response(Class<T> type, int id, HttpRequest req, int status, byte[] body, String... kv) {
        List<HttpHeader> h = headers(kv);
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("messageId", a -> id);
        m.put("initiatingRequest", a -> req);
        m.put("statusCode", a -> (short) status);
        m.put("headers", a -> h);
        m.put("headerValue", a -> value(h, a[0]));
        m.put("body", a -> bytes(body));
        return mock(type, m);
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] gzip(String s) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        try (GZIPOutputStream g = new GZIPOutputStream(o)) {
            g.write(utf8(s));
        }
        return o.toByteArray();
    }

    @BeforeEach
    void setUp() {
        // continueWith(...) and friends only need to return something
        ObjectFactoryLocator.FACTORY = mock(MontoyaObjectFactory.class, Map.of());
        MontoyaApi api = mock(MontoyaApi.class, Map.of(
                "burpSuite", a -> mock(burp.api.montoya.burpsuite.BurpSuite.class, Map.of("exportProjectOptionsAsJson",
                        x -> "{\"target\":{\"scope\":{\"advanced_mode\":false,\"exclude\":[],\"include\":[" + include + "]}}}")),
                "scope", a -> mock(burp.api.montoya.scope.Scope.class, Map.of("isInScope", x -> !include.isEmpty() && String.valueOf(x[0]).startsWith("https://shop.test"))),
                "logging", a -> mock(burp.api.montoya.logging.Logging.class, Map.of("logToError", x -> {
                    throw new AssertionError(Arrays.toString(x));
                })),
                "proxy", a -> mock(burp.api.montoya.proxy.Proxy.class, Map.of("history", x -> List.copyOf(history), "webSocketHistory", x -> List.copyOf(wsHistory)))));
        collector = new TrafficCollector(api, repo);
    }

    @AfterEach
    void tearDown() {
        TrafficCollector.pendingMs = 15_000;
        collector.shutdown();
    }

    private void exchange(int id, String method, String host, String path, String reqBody, int status, byte[] body, String... responseHeaders) {
        InterceptedRequest req = request(InterceptedRequest.class, id, method, host, path, reqBody, "Cookie", "sid=1");
        collector.handleRequestToBeSent(req);
        collector.handleResponseReceived(response(InterceptedResponse.class, id, req, status, body, responseHeaders));
    }

    private Endpoint ep(String path) {
        return repo.get(repo.endpoints().stream().filter(e -> e.path.equals(path)).findFirst().orElseThrow().id);
    }

    @Test
    void collectsWhateverIsInScopeAndNothingElse() throws Exception {
        exchange(1, "GET", "shop.test", "/logo.svg", "", 200, utf8("<svg/>"), "Content-Type", "image/svg+xml");
        exchange(2, "GET", "shop.test", "/legacy/list.do?page=2", "", 200, gzip("<html>목록</html>"), "Content-Type", "text/html", "Content-Encoding", "gzip");
        exchange(3, "POST", "shop.test", "/note", "메모", 204, new byte[0]);
        exchange(4, "GET", "tracker.test", "/api/v1/beacon", "", 200, utf8("{}"), "Content-Type", "application/json");
        collector.drain();
        assertEquals(List.of("/legacy/list.do", "/logo.svg", "/note"), repo.endpoints().stream().map(e -> e.path).sorted().toList());
        assertTrue(ep("/legacy/list.do").latest().response.contains("목록"), "gzip and UTF-8 are decoded");
        assertTrue(ep("/note").latest().request.endsWith("메모"));
        assertEquals(1, repo.stats().path("outOfScope").asInt());
        assertTrue(repo.stats().path("scopeDefined").asBoolean());
    }

    @Test
    void scopeChangesPickUpEarlierTrafficOnce() throws Exception {
        include = "";
        collector.refreshScope();
        exchange(1, "GET", "shop.test", "/home", "", 200, utf8("<html></html>"), "Content-Type", "text/html");
        exchange(2, "GET", "other.test", "/api/x", "", 200, utf8("{}"), "Content-Type", "application/json");
        exchange(3, "GET", "shop.test", "/api/cart", "", 200, utf8("{\"n\":1}"), "Content-Type", "application/json");
        collector.drain();
        assertFalse(repo.stats().path("scopeDefined").asBoolean());
        assertEquals(List.of("/api/cart", "/api/x"), repo.endpoints().stream().map(e -> e.path).sorted().toList(), "no scope: API-like calls from any host");

        for (String[] h : new String[][]{{"/app.css", "text/css"}, {"/api/cart", "application/json"}}) {
            HttpRequest req = request(HttpRequest.class, 0, "GET", "shop.test", h[0], "", "Cookie", "sid=1");
            HttpResponse resp = response(HttpResponse.class, 0, req, 200, utf8("{\"n\":1}"), "Content-Type", h[1]);
            history.add(mock(ProxyHttpRequestResponse.class, Map.of("finalRequest", a -> req, "hasResponse", a -> true, "response", a -> resp, "time", a -> ZonedDateTime.now())));
        }
        HttpRequest up = request(HttpRequest.class, 0, "GET", "shop.test", "/chat", "", "Upgrade", "websocket");
        for (String m : List.of("{\"type\":\"join\",\"room\":7}", "{\"type\":\"say\",\"text\":\"hi\"}")) {
            wsHistory.add(mock(ProxyWebSocketMessage.class, Map.of("webSocketId", a -> 9, "direction", a -> Direction.CLIENT_TO_SERVER, "payload", a -> bytes(utf8(m)),
                    "upgradeRequest", a -> up, "time", a -> ZonedDateTime.now())));
        }
        include = "{\"enabled\":true,\"prefix\":\"https://shop.test\"}";
        collector.scopeChanged();
        collector.scopeChanged();
        collector.drain();
        assertEquals("static", ep("/app.css").kind);
        assertEquals(1, ep("/app.css").hits, "imported once");
        assertEquals(1, ep("/api/cart").hits, "already collected live");
        assertEquals(List.of("join", "say"), repo.endpoints().stream().filter(e -> e.kind.equals("websocket") && e.operation != null).map(e -> e.operation).sorted().toList());
    }

    @Test
    void onlyNewHistoryIsAddedToASavedProject() throws Exception {
        include = "";
        collector.refreshScope();
        long now = System.currentTimeMillis();
        for (long age : new long[]{60_000, 0}) {
            HttpRequest req = request(HttpRequest.class, 0, "GET", "shop.test", age == 0 ? "/api/new" : "/api/old", "");
            HttpResponse resp = response(HttpResponse.class, 0, req, 200, utf8("{}"), "Content-Type", "application/json");
            history.add(mock(ProxyHttpRequestResponse.class, Map.of("finalRequest", a -> req, "hasResponse", a -> true, "response", a -> resp,
                    "time", a -> java.time.Instant.ofEpochMilli(now - age).atZone(java.time.ZoneId.systemDefault()))));
        }
        collector.importSince(now - 60_000);
        collector.drain();
        assertEquals(List.of("/api/new"), repo.endpoints().stream().map(e -> e.path).toList(), "the older message was already in the project");
        collector.requestImport(true);
        collector.drain();
        assertEquals(List.of("/api/new", "/api/old"), repo.endpoints().stream().map(e -> e.path).sorted().toList(), "asked for by the operator: all of it");
    }

    @Test
    void requestsWithoutAnAnswerAreCollected() throws Exception {
        TrafficCollector.pendingMs = -1;
        InterceptedRequest req = request(InterceptedRequest.class, 5, "GET", "shop.test", "/poll?since=3", "", "Accept", "text/event-stream");
        collector.handleRequestToBeSent(req);
        collector.flushPending();
        collector.drain();
        assertEquals("stream", ep("/poll").kind);
        assertEquals(0, ep("/poll").latest().status);
        collector.handleResponseReceived(response(InterceptedResponse.class, 5, req, 200, utf8("data: 1\n\n"), "Content-Type", "text/event-stream"));
        collector.drain();
        assertEquals(1, ep("/poll").hits);
        assertEquals(200, ep("/poll").latest().status);
    }

    @Test
    void webSocketMessagesFlowInLive() throws Exception {
        ProxyMessageHandler[] handler = new ProxyMessageHandler[1];
        HttpRequest up = request(HttpRequest.class, 0, "GET", "shop.test", "/live", "", "Upgrade", "websocket", "Cookie", "sid=1");
        collector.handleWebSocketCreation(mock(ProxyWebSocketCreation.class, Map.of("upgradeRequest", a -> up,
                "proxyWebSocket", a -> mock(burp.api.montoya.proxy.websocket.ProxyWebSocket.class, Map.of("registerProxyMessageHandler", x -> {
                    handler[0] = (ProxyMessageHandler) x[0];
                    return null;
                })))));
        handler[0].handleTextMessageReceived(mock(InterceptedTextMessage.class, Map.of("payload", a -> "{\"type\":\"order\",\"id\":5}", "direction", a -> Direction.CLIENT_TO_SERVER)));
        handler[0].handleTextMessageReceived(mock(InterceptedTextMessage.class, Map.of("payload", a -> "{\"type\":\"order\",\"total\":9}", "direction", a -> Direction.SERVER_TO_CLIENT)));
        handler[0].handleBinaryMessageReceived(mock(InterceptedBinaryMessage.class, Map.of("payload", a -> bytes(new byte[]{1, 2}), "direction", a -> Direction.SERVER_TO_CLIENT)));
        collector.drain();
        Endpoint e = repo.get(repo.endpoints().stream().filter(x -> "order".equals(x.operation)).findFirst().orElseThrow().id);
        assertEquals("WS", e.method);
        assertEquals(3, e.messages.size());
        assertEquals("0102", e.messages.get(2).payload);
        assertTrue(e.latest().response.contains("\"total\":9"));
        assertTrue(e.latest().request.contains("Cookie: sid=1"));
    }
}
