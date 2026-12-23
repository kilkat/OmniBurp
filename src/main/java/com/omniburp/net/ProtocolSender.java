package com.omniburp.net;

import com.omniburp.model.Header;

import java.util.List;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/** Routes requests that carry a WebSocket upgrade to the WebSocket connector and everything else to the HTTP sender. */
public final class ProtocolSender implements HttpSender {
    private final HttpSender http;
    private final WsExchange.Connector ws;
    private final Supplier<List<Header>> headers;
    private final IntSupplier rate;
    private long next = System.nanoTime();

    public ProtocolSender(HttpSender http) {
        this(http, List::of, () -> 0);
    }

    /** {@code headers} are added to every request (bug bounty programs ask for them); {@code rate} limits requests per second. */
    public ProtocolSender(HttpSender http, Supplier<List<Header>> headers, IntSupplier rate) {
        this.http = http;
        this.headers = headers;
        this.rate = rate;
        this.ws = http instanceof WsExchange.Connector c ? c : null;
    }

    @Override
    public RawResponse send(Target target, String rawRequest) throws Exception {
        pace();
        List<Header> own = headers.get();
        String raw = rawRequest;
        if (ws != null || !own.isEmpty()) {
            RawRequest r = RawRequest.parse(rawRequest);
            for (Header h : own) r.setHeader(h.name, h.value);
            if (ws != null && WsExchange.isUpgrade(r)) return WsExchange.run(ws, target, r);
            if (!own.isEmpty()) raw = r.toRaw();
        }
        return http.send(target, raw);
    }

    /** Waits for this request's turn. All of OmniBurp's own requests share one queue. */
    private void pace() throws InterruptedException {
        int perSecond = rate.getAsInt();
        if (perSecond <= 0) return;
        long wait;
        synchronized (this) {
            long now = System.nanoTime();
            next = Math.max(next, now) + 1_000_000_000L / perSecond;
            wait = next - 1_000_000_000L / perSecond - now;
        }
        if (wait > 0) Thread.sleep(wait / 1_000_000, (int) (wait % 1_000_000));
    }
}
