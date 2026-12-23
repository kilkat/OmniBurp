package com.omniburp.model;

/** One WebSocket message observed on (or exchanged with) a WebSocket endpoint. */
public class WsMessage {
    public long ts;
    /** True for client → server. */
    public boolean client;
    public boolean binary;
    public String payload;
    public String sessionTag;

    public WsMessage() {}

    public WsMessage(long ts, boolean client, boolean binary, String payload) {
        this.ts = ts;
        this.client = client;
        this.binary = binary;
        this.payload = payload;
    }

    public static WsMessage text(boolean client, String payload) {
        return new WsMessage(System.currentTimeMillis(), client, false, payload);
    }
}
