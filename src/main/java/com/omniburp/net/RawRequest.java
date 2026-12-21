package com.omniburp.net;

import com.omniburp.model.Header;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Mutable, parsed HTTP/1.x style request (request line, headers, body). */
public class RawRequest {
    public String method = "GET";
    public String target = "/";      // path + optional query
    public String version = "HTTP/1.1";
    public List<Header> headers = new ArrayList<>();
    public String body = "";

    public static RawRequest parse(String raw) {
        RawRequest r = new RawRequest();
        if (raw == null) return r;
        String norm = raw.replace("\r\n", "\n");
        int split = norm.indexOf("\n\n");
        String head = split >= 0 ? norm.substring(0, split) : norm;
        r.body = split >= 0 ? norm.substring(split + 2) : "";
        String[] lines = head.split("\n");
        if (lines.length > 0) {
            String[] parts = lines[0].trim().split(" ");
            if (parts.length >= 1) r.method = parts[0];
            if (parts.length >= 2) r.target = parts[1];
            if (parts.length >= 3) r.version = parts[2];
        }
        for (int i = 1; i < lines.length; i++) {
            String l = lines[i];
            int c = l.indexOf(':');
            if (c <= 0) continue;
            r.headers.add(new Header(l.substring(0, c).trim(), l.substring(c + 1).trim()));
        }
        // Original CRLF bodies keep their content; only the header separator is normalised.
        if (split >= 0 && raw.contains("\r\n")) {
            int rawSplit = raw.indexOf("\r\n\r\n");
            if (rawSplit >= 0) r.body = raw.substring(rawSplit + 4);
        }
        return r;
    }

    public String path() {
        int q = target.indexOf('?');
        return q >= 0 ? target.substring(0, q) : target;
    }

    public String query() {
        int q = target.indexOf('?');
        return q >= 0 ? target.substring(q + 1) : null;
    }

    public void setPathAndQuery(String path, String query) {
        target = (query == null || query.isEmpty()) ? path : path + "?" + query;
    }

    public String header(String name) {
        for (Header h : headers) if (h.name.equalsIgnoreCase(name)) return h.value;
        return null;
    }

    public void setHeader(String name, String value) {
        for (Header h : headers) {
            if (h.name.equalsIgnoreCase(name)) {
                h.value = value;
                return;
            }
        }
        headers.add(new Header(name, value));
    }

    public void removeHeader(String name) {
        headers.removeIf(h -> h.name.equalsIgnoreCase(name));
    }

    public Map<String, String> cookies() {
        Map<String, String> m = new LinkedHashMap<>();
        String c = header("Cookie");
        if (c == null) return m;
        for (String part : c.split(";")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (eq < 0) m.put(p, "");
            else m.put(p.substring(0, eq).trim(), p.substring(eq + 1).trim());
        }
        return m;
    }

    public void setCookies(Map<String, String> cookies) {
        if (cookies.isEmpty()) {
            removeHeader("Cookie");
            return;
        }
        StringBuilder sb = new StringBuilder();
        cookies.forEach((k, v) -> {
            if (sb.length() > 0) sb.append("; ");
            sb.append(k).append('=').append(v);
        });
        setHeader("Cookie", sb.toString());
    }

    public RawRequest copy() {
        RawRequest r = new RawRequest();
        r.method = method;
        r.target = target;
        r.version = version;
        for (Header h : headers) r.headers.add(new Header(h.name, h.value));
        r.body = body;
        return r;
    }

    /** Serialises with CRLF line endings and a recomputed Content-Length when a body exists. */
    public String toRaw() {
        return toRaw(true);
    }

    public String toRaw(boolean fixContentLength) {
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(target).append(' ').append(version).append("\r\n");
        boolean hasBody = body != null && !body.isEmpty();
        for (Header h : headers) {
            if (fixContentLength && h.name.equalsIgnoreCase("Content-Length")) continue;
            sb.append(h.name).append(": ").append(h.value).append("\r\n");
        }
        if (fixContentLength && hasBody) {
            sb.append("Content-Length: ").append(body.getBytes(StandardCharsets.UTF_8).length).append("\r\n");
        }
        sb.append("\r\n");
        if (hasBody) sb.append(body);
        return sb.toString();
    }

    /** Parses an application/x-www-form-urlencoded or query string into ordered pairs (decoded). */
    public static List<String[]> parsePairs(String qs) {
        List<String[]> out = new ArrayList<>();
        if (qs == null || qs.isEmpty()) return out;
        for (String part : qs.split("&")) {
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            String k = eq < 0 ? part : part.substring(0, eq);
            String v = eq < 0 ? "" : part.substring(eq + 1);
            out.add(new String[]{decode(k), decode(v), k, v});
        }
        return out;
    }

    public static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }
}
