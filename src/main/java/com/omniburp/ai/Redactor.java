package com.omniburp.ai;

import com.omniburp.collect.AuthDetector;
import com.omniburp.jwt.Jwt;
import com.omniburp.model.Header;
import com.omniburp.net.RawRequest;
import com.omniburp.net.WsExchange;
import com.omniburp.util.Json;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Replaces credentials with placeholders before captured traffic reaches a model provider, and puts them back when the model uses
 * a placeholder in a request to the same host. Personal data in bodies is not recognised; the dashboard says so.
 */
public final class Redactor {
    private static final String NAMES = "pass(?:word|wd|phrase|code)?|pwd|secret|client_?secret|(?:access|refresh|id|auth|session|csrf|xsrf|bearer|reset)_?token|token|api_?key|"
            + "private_?key|session_?id|sid|otp|pin|cvv|cvc|card_?number";
    private static final Pattern JSON_FIELD = Pattern.compile("(?i)(\\\\?\"(?:" + NAMES + ")\\\\?\"\\s*:\\s*\\\\?\")((?:[^\"\\\\]|\\\\[^\"])+)(?=\\\\?\")");
    private static final Pattern FORM_FIELD = Pattern.compile("(?i)((?:^|[?&\\s])(?:" + NAMES + ")=)([^&\\s\"'<>]+)");
    private static final Pattern PLACEHOLDER = Pattern.compile("<secret-(\\d+)>");
    /** Shorter values are masked where they appear as a credential, but not everywhere: "alice" may be a session id and a name. */
    private static final int GLOBAL = 8;

    private record Secret(String value, String host) {}

    private final boolean on;
    private final Map<String, Integer> ids = new HashMap<>();
    private final List<Secret> secrets = new ArrayList<>();

    public Redactor(boolean on) {
        this.on = on;
    }

    private String mask(String value, String host) {
        if (value == null || value.isBlank() || PLACEHOLDER.matcher(value).matches()) return value;
        Integer id = ids.computeIfAbsent(host + "\n" + value, k -> {
            secrets.add(new Secret(value, host));
            return secrets.size();
        });
        return "<secret-" + id + ">";
    }

    /** Masks a raw HTTP message (request or response). */
    public synchronized String message(String host, String raw) {
        if (!on || raw == null) return raw;
        RawRequest r = RawRequest.parse(raw);   // the start line is kept as is, so this also works for responses
        int eol = raw.indexOf('\n');
        StringBuilder sb = new StringBuilder(eol < 0 ? raw : raw.substring(0, eol).trim()).append("\r\n");
        for (Header h : r.headers) sb.append(h.name).append(": ").append(header(host, h.name, h.value)).append("\r\n");
        return text(host, sb.append("\r\n").append(r.body).toString());
    }

    private String header(String host, String name, String value) {
        if (name.equalsIgnoreCase("Cookie")) {
            StringBuilder sb = new StringBuilder();
            for (String p : value.split(";\\s*")) sb.append(sb.length() == 0 ? "" : "; ").append(cookie(host, p));
            return sb.toString();
        }
        if (name.equalsIgnoreCase("Set-Cookie")) {
            int semi = value.indexOf(';');
            return semi < 0 ? cookie(host, value) : cookie(host, value.substring(0, semi)) + value.substring(semi);
        }
        if (name.equalsIgnoreCase(WsExchange.PRELUDE_HEADER)) {
            // the first messages of a WebSocket often sign in; encoded, nothing in them would be recognised
            List<String> messages = WsExchange.decodePrelude(value);
            return messages.isEmpty() ? mask(value, host) : Json.write(Json.valueToTree(messages.stream().map(m -> text(host, m)).toList()));
        }
        if (!AuthDetector.isAuthHeader(name)) return value;
        int sp = value.indexOf(' ');
        return sp > 0 && sp < 12 ? value.substring(0, sp + 1) + mask(value.substring(sp + 1), host) : mask(value, host);
    }

    private String cookie(String host, String pair) {
        int eq = pair.indexOf('=');
        if (eq < 0) return pair;
        String n = pair.substring(0, eq), v = pair.substring(eq + 1);
        return AuthDetector.SESSION_COOKIE.matcher(n.trim()).matches() || v.length() >= 16 ? n + "=" + mask(v, host) : pair;
    }

    /** Masks a single parameter value when its name says it is a credential. */
    synchronized String value(String host, String name, String v) {
        if (!on || v == null || v.isEmpty()) return v;
        String n = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('#')) + 1);
        return n.matches("(?i)" + NAMES) || AuthDetector.isAuthHeader(n) ? mask(v, host) : text(host, v);
    }

    /** Masks a cookie value. */
    synchronized String cookieValue(String host, String name, String v) {
        return !on ? v : cookie(host, name + "=" + v).substring(name.length() + 1);
    }

    /** Masks credentials inside any text: known values, JSON Web Tokens and fields with telling names. */
    public synchronized String text(String host, String s) {
        if (!on || s == null || s.isEmpty()) return s;
        String out = replace(JSON_FIELD, s, host);
        out = replace(FORM_FIELD, out, host);
        Matcher jwt = Jwt.TOKEN.matcher(out);
        out = jwt.replaceAll(m -> Matcher.quoteReplacement(mask(m.group(), host)));
        for (int i = 0; i < secrets.size(); i++) {
            String v = secrets.get(i).value;
            if (v.length() >= GLOBAL) out = out.replace(v, "<secret-" + (i + 1) + ">");
        }
        return out;
    }

    private String replace(Pattern p, String s, String host) {
        return p.matcher(s).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + mask(m.group(2), host)));
    }

    /** Puts real values back; a credential is only ever sent to the host it was captured from. */
    synchronized String reveal(String host, String s) {
        if (!on || s == null || !s.contains("<secret-")) return s;
        return PLACEHOLDER.matcher(s).replaceAll(m -> {
            int i = Integer.parseInt(m.group(1)) - 1;
            if (i < 0 || i >= secrets.size()) return Matcher.quoteReplacement(m.group());
            Secret x = secrets.get(i);
            if (!x.host.equalsIgnoreCase(host)) throw new IllegalArgumentException(m.group() + " belongs to " + x.host + " and is not sent to " + host);
            return Matcher.quoteReplacement(x.value);
        });
    }
}
