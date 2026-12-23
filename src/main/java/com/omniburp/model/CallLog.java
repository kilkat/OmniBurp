package com.omniburp.model;

/** Lightweight record of one observed call, used to build the Flow graph. */
public class CallLog {
    public long ts;
    public String kind;        // "api", "page", "websocket", …
    public String method;
    public String host;
    public String origin;
    public String path;        // concrete path without query
    public String endpointId;  // null for pages seen while no Burp scope is defined
    public String referer;     // page URL without query, or null
    public String requestOrigin;
    public String sessionTag;
    public int status;
}
