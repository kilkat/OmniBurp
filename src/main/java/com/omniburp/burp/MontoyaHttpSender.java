package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.TextMessage;
import burp.api.montoya.websocket.extension.ExtensionWebSocket;
import burp.api.montoya.websocket.extension.ExtensionWebSocketCreation;
import burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler;
import com.omniburp.model.Header;
import com.omniburp.net.HttpSender;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.net.WsExchange;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.LinkedBlockingQueue;

/** Sends requests and opens WebSockets through Burp's own network stack (respects Burp's upstream / TLS settings). */
public class MontoyaHttpSender implements HttpSender, WsExchange.Connector {
    private final MontoyaApi api;

    public MontoyaHttpSender(MontoyaApi api) {
        this.api = api;
    }

    private static HttpRequest request(Target target, String raw) {
        return request(target.host(), target.port(), target.secure(), raw);
    }

    public static HttpRequest request(String host, int port, boolean tls, String raw) {
        HttpService svc = HttpService.httpService(host, port, tls);
        // bytes, not a String: Burp maps characters to single bytes, which would break non-ASCII bodies and their Content-Length
        return HttpRequest.httpRequest(svc, ByteArray.byteArray(raw.getBytes(StandardCharsets.UTF_8)));
    }

    @Override
    public RawResponse send(Target target, String rawRequest) {
        HttpRequest req = request(target, rawRequest);
        long t0 = System.nanoTime();
        HttpRequestResponse rr = api.http().sendRequest(req);
        HttpResponse resp = rr.response();
        if (resp == null) throw new IllegalStateException("No response from " + target.baseUrl());
        return convert(resp, t0);
    }

    private RawResponse convert(HttpResponse resp, long t0) {
        RawResponse out = new RawResponse();
        out.durationMs = (System.nanoTime() - t0) / 1_000_000;
        out.status = resp.statusCode();
        out.version = resp.httpVersion();
        for (HttpHeader h : resp.headers()) out.headers.add(new Header(h.name(), h.value()));
        out.body = Bodies.response(api, resp);
        return out;
    }

    @Override
    public WsExchange.Socket open(Target target, RawRequest upgrade, LinkedBlockingQueue<String> inbox) throws Exception {
        long t0 = System.nanoTime();
        ExtensionWebSocketCreation c = api.websockets().createWebSocket(request(target, upgrade.toRaw()));
        if (c.webSocket().isEmpty()) {
            if (c.upgradeResponse().isPresent()) throw new WsExchange.Refused(convert(c.upgradeResponse().get(), t0));
            throw new IllegalStateException("WebSocket to " + target.baseUrl() + " failed: " + c.status());
        }
        ExtensionWebSocket ws = c.webSocket().get();
        ws.registerMessageHandler(new ExtensionWebSocketMessageHandler() {
            @Override
            public void textMessageReceived(TextMessage m) {
                inbox.offer(m.payload());
            }

            @Override
            public void binaryMessageReceived(BinaryMessage m) {
                inbox.offer(Bodies.text(m.payload().getBytes(), null));
            }
        });
        return new WsExchange.Socket() {
            @Override
            public void send(String text) {
                ws.sendTextMessage(text);
            }

            @Override
            public void close() {
                ws.close();
            }
        };
    }
}
