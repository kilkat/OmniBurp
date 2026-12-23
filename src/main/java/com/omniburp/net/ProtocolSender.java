package com.omniburp.net;

/** Routes requests that carry a WebSocket upgrade to the WebSocket connector and everything else to the HTTP sender. */
public final class ProtocolSender implements HttpSender {
    private final HttpSender http;
    private final WsExchange.Connector ws;

    public ProtocolSender(HttpSender http) {
        this.http = http;
        this.ws = http instanceof WsExchange.Connector c ? c : null;
    }

    @Override
    public RawResponse send(Target target, String rawRequest) throws Exception {
        if (ws != null) {
            RawRequest r = RawRequest.parse(rawRequest);
            if (WsExchange.isUpgrade(r)) return WsExchange.run(ws, target, r);
        }
        return http.send(target, rawRequest);
    }
}
