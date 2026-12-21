package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.model.Header;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/** Proxy response handler: converts proxied traffic into {@link ObservedExchange}s off the proxy thread. */
public class TrafficCollector implements ProxyResponseHandler {
    private static final int MAX_BODY = 512 * 1024;

    private final MontoyaApi api;
    private final ApiRepository repo;
    private final ExecutorService worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
            new LinkedBlockingQueue<>(20000), r -> {
                Thread t = new Thread(r, "omniburp-collector");
                t.setDaemon(true);
                return t;
            }, new ThreadPoolExecutor.DiscardOldestPolicy());

    public TrafficCollector(MontoyaApi api, ApiRepository repo) {
        this.api = api;
        this.repo = repo;
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        try {
            HttpRequest req = response.initiatingRequest();
            long ts = System.currentTimeMillis();
            worker.execute(() -> {
                try {
                    repo.record(convert(req, response, ts));
                } catch (Throwable t) {
                    api.logging().logToError("OmniBurp collector: " + t);
                }
            });
        } catch (Throwable t) {
            api.logging().logToError("OmniBurp collector: " + t);
        }
        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        return ProxyResponseToBeSentAction.continueWith(response);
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
        ex.requestBody = req.body().length() > MAX_BODY ? "" : req.bodyToString();
        ex.status = resp.statusCode();
        for (HttpHeader h : resp.headers()) ex.responseHeaders.add(new Header(h.name(), h.value()));
        ex.responseBody = responseBody(resp);
        try {
            ex.inScope = api.scope().isInScope(req.url());
        } catch (Throwable ignored) {
            ex.inScope = null;
        }
        return ex;
    }

    private static String responseBody(HttpResponse resp) {
        String ct = String.valueOf(resp.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        if (ct.startsWith("image/") || ct.startsWith("video/") || ct.startsWith("audio/") || ct.startsWith("font/")
                || ct.contains("octet-stream") || ct.contains("zip") || ct.contains("pdf")) {
            return "";
        }
        byte[] body = resp.body().getBytes();
        if (body.length > MAX_BODY) return "";
        String enc = String.valueOf(resp.headerValue("Content-Encoding")).toLowerCase(Locale.ROOT);
        try {
            if (enc.contains("gzip")) body = readAll(new GZIPInputStream(new ByteArrayInputStream(body)));
            else if (enc.contains("deflate")) body = readAll(new InflaterInputStream(new ByteArrayInputStream(body)));
            else if (enc.contains("br")) return "";
        } catch (Exception e) {
            return "";
        }
        return new String(body, StandardCharsets.UTF_8);
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try (in) {
            return in.readNBytes(MAX_BODY * 4);
        }
    }

    public void shutdown() {
        worker.shutdownNow();
    }
}
