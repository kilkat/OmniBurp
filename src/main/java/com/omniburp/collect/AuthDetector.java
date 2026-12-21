package com.omniburp.collect;

import com.omniburp.net.RawRequest;
import com.omniburp.util.Text;

import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/** Detects authentication material in a request and derives a stable session tag from it. */
public final class AuthDetector {
    public static final Pattern SESSION_COOKIE = Pattern.compile(
            "(?i).*(sess|sid|token|auth|jwt|login|remember|user|account|identity|connect\\.sid|csrf).*");
    public static final Set<String> AUTH_HEADERS = Set.of(
            "authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token",
            "x-session-token", "x-amz-security-token", "x-csrf-token", "x-xsrf-token", "proxy-authorization");

    private AuthDetector() {}

    /** Detected auth types and the material identifying the caller. */
    public record AuthInfo(Set<String> types, String material) {
        public boolean present() {
            return !types.isEmpty();
        }

        public String sessionTag() {
            return material.isEmpty() ? "anon" : "s-" + Text.sha1(material).substring(0, 6);
        }
    }

    public static AuthInfo detect(ObservedExchange ex) {
        RawRequest r = new RawRequest();
        r.headers = ex.requestHeaders;
        return detect(r);
    }

    public static AuthInfo detect(RawRequest r) {
        Set<String> types = new TreeSet<>();
        StringBuilder material = new StringBuilder();
        String authz = r.header("Authorization");
        if (authz != null && !authz.isBlank()) {
            String l = authz.toLowerCase();
            if (l.startsWith("bearer")) types.add("bearer");
            else if (l.startsWith("basic")) types.add("basic");
            else types.add("authorization");
            material.append("authz=").append(authz).append(';');
        }
        for (var h : r.headers) {
            String n = h.name.toLowerCase();
            if (n.equals("authorization") || n.equals("cookie") || n.contains("csrf") || n.contains("xsrf")) continue;
            if (AUTH_HEADERS.contains(n)) {
                types.add("api-key");
                material.append(n).append('=').append(h.value).append(';');
            }
        }
        Map<String, String> cookies = r.cookies();
        for (var e : cookies.entrySet()) {
            String n = e.getKey();
            if (SESSION_COOKIE.matcher(n).matches() && !n.toLowerCase().contains("csrf") && !n.toLowerCase().contains("xsrf")) {
                types.add("cookie");
                material.append("c:").append(n).append('=').append(e.getValue()).append(';');
            }
        }
        return new AuthInfo(types, material.toString());
    }

    /** True for header names that carry credentials and must be swapped during IDOR replay. */
    public static boolean isAuthHeader(String name) {
        String n = name.toLowerCase();
        return n.equals("cookie") || AUTH_HEADERS.contains(n);
    }
}
