package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction;
import burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;
import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.collect.WebSocketRecorder;
import com.omniburp.model.Header;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Collects everything that passes Burp's proxy: HTTP exchanges, requests that never get an answer (long polling, streams) and
 * WebSocket messages, plus whatever is already in the proxy history. Conversion happens off the proxy threads; the repository
 * decides, by target scope and capture mode, what is kept.
 */
public class TrafficCollector implements ProxyRequestHandler, ProxyResponseHandler, ProxyWebSocketCreationHandler {
    private static final int MAX_HISTORY = 50_000;
    private static final int MAX_SEEN = 200_000;
    /** A request still unanswered after this long is recorded on its own. */
    static long pendingMs = 15_000;

    private record Pending(HttpRequest request, long ts) {}

    private final MontoyaApi api;
    private final ApiRepository repo;
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
            new LinkedBlockingQueue<>(20000), r -> daemon(r, "omniburp-collector"), new ThreadPoolExecutor.DiscardOldestPolicy());
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> daemon(r, "omniburp-pending"));
    private final Map<Integer, Pending> pending = new ConcurrentHashMap<>();
    /** Message ids already recorded without a response. */
    private final Set<Integer> flushed = ConcurrentHashMap.newKeySet();
    /** Fingerprints of recorded messages, so importing the history does not count them twice. Worker thread only. */
    private final Set<String> seen = java.util.Collections.newSetFromMap(new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) {
            return size() > MAX_SEEN;
        }
    });
    private volatile Boolean scopeDefined;

    public TrafficCollector(MontoyaApi api, ApiRepository repo) {
        this.api = api;
        this.repo = repo;
        refreshScope();
        timer.scheduleWithFixedDelay(this::flushPending, 2, 2, TimeUnit.SECONDS);
    }

    private static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        return t;
    }

    private void submit(Runnable r) {
        try {
            worker.execute(() -> {
                try {
                    r.run();
                } catch (Throwable t) {
                    api.logging().logToError("OmniBurp collector: " + t);
                }
            });
        } catch (Throwable t) {
            api.logging().logToError("OmniBurp collector: " + t);
        }
    }

    // ------------------------------------------------------------------ scope

    /** Re-reads the project's target scope. Without any include rule Burp reports every URL as out of scope. */
    public final void refreshScope() {
        Boolean defined = null;
        try {
            JsonNode scope = Json.tree(api.burpSuite().exportProjectOptionsAsJson("target.scope")).path("target").path("scope");
            if (scope.has("include")) {
                defined = false;
                for (JsonNode rule : scope.path("include")) if (rule.path("enabled").asBoolean(true)) defined = true;
            }
        } catch (Throwable ignored) {
            // older Burp: inferred from the first in-scope URL instead
        }
        scopeDefined = defined;
        repo.setScopeDefined(defined);
    }

    /** Burp's verdict, or null while no scope is defined. */
    public Boolean inScope(String url) {
        if (Boolean.FALSE.equals(scopeDefined)) return null;
        try {
            boolean in = api.scope().isInScope(url);
            if (in && scopeDefined == null) {
                scopeDefined = true;
                repo.setScopeDefined(true);
            }
            return scopeDefined == null ? null : in;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Applies a changed scope, then picks up matching traffic that was browsed before the change. */
    public void scopeChanged() {
        submit(() -> {
            refreshScope();
            if (Boolean.TRUE.equals(scopeDefined)) importHistory(false, 0);
        });
    }

    // ------------------------------------------------------------------ HTTP

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest request) {
        return ProxyRequestReceivedAction.continueWith(request);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest request) {
        if (pending.size() < 5000) pending.put(request.messageId(), new Pending(request, System.currentTimeMillis()));
        return ProxyRequestToBeSentAction.continueWith(request);
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        int id = response.messageId();
        Pending p = pending.remove(id);
        long ts = p != null ? p.ts : System.currentTimeMillis();
        boolean late = flushed.remove(id);
        submit(() -> {
            HttpRequest req = response.initiatingRequest();
            // 101 responses are followed by the WebSocket handler, which records the connection
            if (response.statusCode() == 101) return;
            ObservedExchange ex = convert(req, response, ts);
            ex.lateResponse = late;
            record(ex);
        });
        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        return ProxyResponseToBeSentAction.continueWith(response);
    }

    /** Records requests that have been waiting for a response for a while. */
    void flushPending() {
        long limit = System.currentTimeMillis() - pendingMs;
        for (var e : pending.entrySet()) {
            if (e.getValue().ts > limit || !pending.remove(e.getKey(), e.getValue())) continue;
            HttpRequest req = e.getValue().request;
            if ("websocket".equalsIgnoreCase(req.headerValue("Upgrade"))) continue;
            if (flushed.size() > 5000) flushed.clear();
            flushed.add(e.getKey());
            submit(() -> record(convert(req, null, e.getValue().ts)));
        }
    }

    private void record(ObservedExchange ex) {
        if (repo.record(ex)) seen.add(fingerprint(ex));
    }

    private static String fingerprint(ObservedExchange ex) {
        return Text.sha1(ex.method + " " + ex.url() + "\n" + ex.requestHeader("Cookie") + "\n" + ex.requestHeader("Authorization") + "\n" + ex.requestBody);
    }

    private ObservedExchange convert(HttpRequest req, HttpResponse resp, long ts) {
        ObservedExchange ex = new ObservedExchange();
        var svc = req.httpService();
        ex.scheme = svc.secure() ? "https" : "http";
        ex.host = svc.host();
        ex.port = svc.port();
        ex.method = req.method();
        ex.target = req.path();
        ex.httpVersion = req.httpVersion();
        ex.timestamp = ts;
        for (HttpHeader h : req.headers()) ex.requestHeaders.add(new Header(h.name(), h.value()));
        ex.requestBody = req.body().length() > Bodies.MAX_BODY ? "" : Bodies.text(req.body().getBytes(), null);
        if (resp != null) {
            ex.status = resp.statusCode();
            for (HttpHeader h : resp.headers()) ex.responseHeaders.add(new Header(h.name(), h.value()));
            ex.responseBody = Bodies.binaryType(resp) ? "" : Bodies.response(api, resp);
        }
        ex.inScope = inScope(ex.url());
        return ex;
    }

    // ------------------------------------------------------------------ WebSocket

    @Override
    public void handleWebSocketCreation(ProxyWebSocketCreation creation) {
        HttpRequest upgrade = creation.upgradeRequest();
        long opened = System.currentTimeMillis();
        WebSocketRecorder[] rec = new WebSocketRecorder[1];
        submit(() -> rec[0] = new WebSocketRecorder(repo, convert(upgrade, null, opened)));
        creation.proxyWebSocket().registerProxyMessageHandler(new ProxyMessageHandler() {
            private void message(Direction d, String text, byte[] binary) {
                long ts = System.currentTimeMillis();
                boolean client = d == Direction.CLIENT_TO_SERVER;
                submit(() -> {
                    if (rec[0] == null) return;
                    if (text == null) rec[0].binary(client, binary, ts);
                    else {
                        rec[0].text(client, text, ts);
                        seen.add(wsFingerprint(upgrade.url(), client, text));
                    }
                });
            }

            @Override
            public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage m) {
                message(m.direction(), m.payload(), null);
                return TextMessageReceivedAction.continueWith(m);
            }

            @Override
            public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage m) {
                return TextMessageToBeSentAction.continueWith(m);
            }

            @Override
            public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage m) {
                message(m.direction(), null, m.payload().getBytes());
                return BinaryMessageReceivedAction.continueWith(m);
            }

            @Override
            public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage m) {
                return BinaryMessageToBeSentAction.continueWith(m);
            }
        });
    }

    private static String wsFingerprint(String url, boolean client, String payload) {
        return Text.sha1("ws " + client + " " + url + "\n" + payload);
    }

    // ------------------------------------------------------------------ history

    /** Queues an import of the proxy history; {@code again} also re-reads messages that were already collected (and cleared). */
    public void requestImport(boolean again) {
        submit(() -> importHistory(again, 0));
    }

    /** Queues an import of the messages after {@code since}, which came in while OmniBurp was not loaded. */
    public void importSince(long since) {
        submit(() -> importHistory(false, since));
    }

    private void importHistory(boolean again, long since) {
        if (again) seen.clear();
        int n = 0;
        List<ProxyHttpRequestResponse> http = api.proxy().history();
        for (ProxyHttpRequestResponse h : http.subList(Math.max(0, http.size() - MAX_HISTORY), http.size())) {
            HttpRequest req = h.finalRequest();
            if (Boolean.FALSE.equals(inScope(req.url())) || (h.hasResponse() && h.response().statusCode() == 101)) continue;
            long ts = millis(h.time());
            if (ts <= since) continue;
            ObservedExchange ex = convert(req, h.hasResponse() ? h.response() : null, ts);
            ex.imported = true;
            if (seen.contains(fingerprint(ex))) continue;
            record(ex);
            n++;
        }
        Map<Integer, List<ProxyWebSocketMessage>> sockets = new LinkedHashMap<>();
        for (ProxyWebSocketMessage m : api.proxy().webSocketHistory()) sockets.computeIfAbsent(m.webSocketId(), k -> new ArrayList<>()).add(m);
        Map<Integer, WebSocketRecorder> recorders = new HashMap<>();
        for (var e : sockets.entrySet()) {
            for (ProxyWebSocketMessage m : e.getValue()) {
                if (millis(m.time()) <= since) continue;
                HttpRequest up = m.upgradeRequest();
                boolean client = m.direction() == Direction.CLIENT_TO_SERVER;
                String text = Bodies.text(m.payload().getBytes(), null);
                if (Boolean.FALSE.equals(inScope(up.url())) || !seen.add(wsFingerprint(up.url(), client, text))) continue;
                recorders.computeIfAbsent(e.getKey(), k -> {
                    ObservedExchange handshake = convert(up, null, millis(m.time()));
                    handshake.imported = true;
                    return new WebSocketRecorder(repo, handshake);
                })
                        .text(client, text, millis(m.time()));
                n++;
            }
        }
        if (n > 0) api.logging().logToOutput("OmniBurp: collected " + n + " message(s) from the proxy history.");
    }

    private static long millis(ZonedDateTime t) {
        return t == null ? System.currentTimeMillis() : t.toInstant().toEpochMilli();
    }

    /** Waits until everything queued so far has been processed (tests). */
    void drain() throws Exception {
        worker.submit(() -> { }).get(20, TimeUnit.SECONDS);
    }

    public void shutdown() {
        timer.shutdownNow();
        worker.shutdownNow();
    }
}
