package com.omniburp.collect;

import com.omniburp.model.WsMessage;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Follows one WebSocket connection and files its messages under the matching endpoints. Not thread-safe. */
public final class WebSocketRecorder {
    private static final int MAX_PRELUDE = 5;
    private static final int MAX_PRELUDE_CHARS = 8000;

    private final ApiRepository repo;
    private final ObservedExchange handshake;
    private final List<String> sent = new ArrayList<>();
    private final String handshakeId;
    private String current;

    public WebSocketRecorder(ApiRepository repo, ObservedExchange handshake) {
        this.repo = repo;
        this.handshake = handshake;
        this.handshakeId = repo.recordWebSocket(handshake, null, null, handshake.timestamp);
        this.current = handshakeId;
    }

    public void text(boolean fromClient, String payload, long ts) {
        if (handshakeId == null || payload == null) return;
        if (fromClient && !ApiRepository.heartbeat(payload)) {
            String id = repo.recordWebSocket(handshake, payload, List.copyOf(sent), ts);
            if (id != null) current = id;
            // the first messages usually authenticate or subscribe; later ones do not change what a replay needs
            if (sent.size() < MAX_PRELUDE && payload.length() <= MAX_PRELUDE_CHARS) sent.add(payload);
        }
        repo.webSocketMessage(current, new WsMessage(ts, fromClient, false, payload));
    }

    public void binary(boolean fromClient, byte[] payload, long ts) {
        if (handshakeId == null) return;
        int n = Math.min(payload.length, 512);
        String hex = HexFormat.of().formatHex(payload, 0, n) + (payload.length > n ? "… (" + payload.length + " bytes)" : "");
        repo.webSocketMessage(current, new WsMessage(ts, fromClient, true, hex));
    }
}
