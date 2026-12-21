package com.omniburp.net;

import com.omniburp.model.Header;

import java.util.ArrayList;
import java.util.List;

/** A received HTTP response. */
public class RawResponse {
    public int status;
    public String version = "HTTP/1.1";
    public List<Header> headers = new ArrayList<>();
    public String body = "";
    public long durationMs;

    public String header(String name) {
        for (Header h : headers) if (h.name.equalsIgnoreCase(name)) return h.value;
        return null;
    }

    public String toRaw() {
        StringBuilder sb = new StringBuilder();
        sb.append(version).append(' ').append(status).append("\r\n");
        for (Header h : headers) sb.append(h.name).append(": ").append(h.value).append("\r\n");
        sb.append("\r\n");
        if (body != null) sb.append(body);
        return sb.toString();
    }
}
