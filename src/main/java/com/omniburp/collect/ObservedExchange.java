package com.omniburp.collect;

import com.omniburp.model.Header;

import java.util.ArrayList;
import java.util.List;

/** A captured request/response pair, independent of Burp's API so it can be fed from tests. */
public class ObservedExchange {
    public String scheme = "https";
    public String host;
    public int port = 443;
    public String method = "GET";
    public String target = "/";          // path + optional query
    public String httpVersion = "HTTP/1.1";
    public List<Header> requestHeaders = new ArrayList<>();
    public String requestBody = "";
    public int status;
    public List<Header> responseHeaders = new ArrayList<>();
    public String responseBody = "";
    public long timestamp = System.currentTimeMillis();
    /** Burp scope verdict, or null when unknown (DevServer / tests). */
    public Boolean inScope;
    /** Read from the proxy history rather than live; not counted again when it is already on record. */
    public boolean imported;
    /** Response to a request that was already recorded while it was still pending (long-poll, stream). */
    public boolean lateResponse;

    public String requestHeader(String name) {
        for (Header h : requestHeaders) if (h.name.equalsIgnoreCase(name)) return h.value;
        return null;
    }

    public String responseHeader(String name) {
        for (Header h : responseHeaders) if (h.name.equalsIgnoreCase(name)) return h.value;
        return null;
    }

    public String path() {
        int q = target.indexOf('?');
        return q >= 0 ? target.substring(0, q) : target;
    }

    public String query() {
        int q = target.indexOf('?');
        return q >= 0 ? target.substring(q + 1) : null;
    }

    public boolean secure() {
        return "https".equalsIgnoreCase(scheme);
    }

    public String origin() {
        boolean def = (secure() && port == 443) || (!secure() && port == 80);
        return scheme + "://" + host + (def ? "" : ":" + port);
    }

    public String url() {
        return origin() + target;
    }

    public String rawRequest() {
        StringBuilder sb = new StringBuilder();
        String ver = httpVersion == null || httpVersion.startsWith("HTTP/2") ? "HTTP/1.1" : httpVersion;
        sb.append(method).append(' ').append(target).append(' ').append(ver).append("\r\n");
        boolean hasHost = false;
        for (Header h : requestHeaders) {
            if (h.name.startsWith(":")) continue;
            if (h.name.equalsIgnoreCase("Host")) hasHost = true;
            sb.append(h.name).append(": ").append(h.value).append("\r\n");
        }
        if (!hasHost) {
            boolean def = (secure() && port == 443) || (!secure() && port == 80);
            sb.insert(sb.indexOf("\r\n") + 2, "Host: " + host + (def ? "" : ":" + port) + "\r\n");
        }
        sb.append("\r\n");
        if (requestBody != null) sb.append(requestBody);
        return sb.toString();
    }

    public String rawResponse() {
        StringBuilder sb = new StringBuilder();
        String ver = httpVersion == null ? "HTTP/1.1" : httpVersion;
        sb.append(ver).append(' ').append(status).append("\r\n");
        for (Header h : responseHeaders) sb.append(h.name).append(": ").append(h.value).append("\r\n");
        sb.append("\r\n");
        if (responseBody != null) sb.append(responseBody);
        return sb.toString();
    }

    /** Builder helper for tests and demo data. */
    public static ObservedExchange of(String method, String url, int status, String respBody) {
        java.net.URI u = java.net.URI.create(url);
        ObservedExchange e = new ObservedExchange();
        e.scheme = u.getScheme();
        e.host = u.getHost();
        e.port = u.getPort() > 0 ? u.getPort() : ("https".equals(u.getScheme()) ? 443 : 80);
        e.method = method;
        e.target = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath())
                + (u.getRawQuery() != null ? "?" + u.getRawQuery() : "");
        e.status = status;
        e.responseBody = respBody == null ? "" : respBody;
        boolean def = (e.secure() && e.port == 443) || (!e.secure() && e.port == 80);
        e.requestHeaders.add(new Header("Host", e.host + (def ? "" : ":" + e.port)));
        if (respBody != null && !respBody.isEmpty()) {
            String t = respBody.trim();
            e.responseHeaders.add(new Header("Content-Type",
                    t.startsWith("{") || t.startsWith("[") ? "application/json" : "text/html; charset=utf-8"));
        }
        return e;
    }

    public ObservedExchange header(String name, String value) {
        requestHeaders.add(new Header(name, value));
        return this;
    }

    public ObservedExchange body(String contentType, String body) {
        requestHeaders.add(new Header("Content-Type", contentType));
        requestBody = body;
        return this;
    }

    public ObservedExchange at(long ts) {
        timestamp = ts;
        return this;
    }
}
