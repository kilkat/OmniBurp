package com.omniburp.collect;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.net.BodyFormat;
import com.omniburp.net.RawRequest;
import com.omniburp.util.Text;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Names the operation behind a multiplexed URL. GraphQL, SOAP, JSON-RPC, ASP.NET postbacks and {@code ?action=} style
 * handlers send many different calls to one path; without this they would collapse into a single endpoint and only the
 * most recent call would ever be tested.
 */
public final class Operations {
    private static final Pattern GRAPHQL = Pattern.compile("(?s)^\\s*(?:#[^\\n]*\\n\\s*)*(query|mutation|subscription)\\b\\s*([A-Za-z_]\\w*)?[^{]*\\{\\s*([A-Za-z_]\\w*)?");
    private static final Pattern GRAPHQL_SHORT = Pattern.compile("(?s)^\\s*\\{\\s*([A-Za-z_]\\w*)");
    private static final Pattern SOAP_BODY = Pattern.compile("(?s)<(?:[\\w.-]+:)?Body\\b[^>]*>\\s*<(?:[\\w.-]+:)?([\\w.-]+)");
    private static final Pattern IDENT = Pattern.compile("^[A-Za-z_][\\w.$:/-]{0,80}$");
    private static final Pattern BUTTON = Pattern.compile("(?i)^(?:.*[$:])?((?:btn|button|cmd|lnk|link|imgbtn|submit)\\w*)(?:\\.[xy])?$");
    private static final Pattern DYNAMIC_PATH = Pattern.compile("(?i).*\\.(aspx?|ashx|asmx|axd|php\\d?|do|action|jsp|jspx|cgi|cfm|pl|dll|nsf)$|.*/(ajax|rpc|gateway|dispatch|handler|service|api)/?$");
    private static final Set<String> SELECTORS = Set.of("action", "cmd", "command", "do", "op", "operation", "method", "act", "handler", "func", "function", "service", "mode");

    private Operations() {}

    /** Operation label, or null when the URL alone identifies the call. */
    public static String detect(ObservedExchange ex) {
        String ct = Text.nz(ex.requestHeader("Content-Type"));
        String body = Text.nz(ex.requestBody);
        String path = ex.path();

        String soap = ex.requestHeader("SOAPAction");
        if (soap != null) {
            String s = soap.replace("\"", "").trim();
            String last = s.substring(Math.max(s.lastIndexOf('/'), s.lastIndexOf('#')) + 1);
            if (IDENT.matcher(last).matches()) return last;
        }
        BodyFormat.Type type = BodyFormat.of(ct, body);
        if (type == BodyFormat.Type.XML) {
            Matcher m = SOAP_BODY.matcher(body);
            if (m.find()) return m.group(1);
        }
        if (type == BodyFormat.Type.JSON) {
            JsonNode n = BodyFormat.json(body);
            if (n.isArray() && !n.isEmpty()) n = n.get(0);
            if (n.path("query").isTextual()) {
                String g = graphql(n.path("query").asText(), n.path("operationName").asText(null));
                if (g != null) return g;
            }
            if (n.path("operationName").isTextual() && n.has("extensions")) return clean(n.path("operationName").asText()); // persisted query
            if (n.path("method").isTextual() && (n.has("jsonrpc") || (n.has("params") && n.has("id")))) return clean(n.path("method").asText());
        }
        var query = RawRequest.parsePairs(ex.query());
        if (path.toLowerCase(Locale.ROOT).contains("graphql")) {
            String q = null, name = null;
            for (String[] p : query) {
                if (p[0].equals("query")) q = p[1];
                if (p[0].equals("operationName")) name = p[1];
            }
            if (q != null) return graphql(q, name);
        }
        if (type == BodyFormat.Type.FORM) {
            boolean webForms = false;
            String button = null;
            var form = RawRequest.parsePairs(body.trim());
            for (String[] p : form) {
                if (p[0].equals("__EVENTTARGET") && !p[1].isBlank()) return clean(p[1]);
                if (p[0].startsWith("__VIEWSTATE")) webForms = true;
                Matcher b = BUTTON.matcher(p[0]);
                if (button == null && b.matches()) button = b.group(1);
            }
            if (webForms) return button;
            String sel = selector(path, form);
            if (sel != null) return sel;
        }
        return selector(path, query);
    }

    /** Message type of a WebSocket payload: JSON {@code type / action / event / …} or a Socket.IO event name; null when untyped. */
    public static String message(String payload) {
        JsonNode n = BodyFormat.json(payload);
        if (n == null) return null;
        if (n.isArray()) return n.path(0).isTextual() ? clean(n.path(0).asText()) : n.path(0).isObject() ? typeOf(n.path(0)) : null;
        return typeOf(n);
    }

    private static String typeOf(JsonNode n) {
        for (String k : new String[]{"type", "action", "event", "method", "op", "command", "cmd", "topic", "kind"}) {
            if (n.path(k).isTextual()) {
                String s = clean(n.path(k).asText());
                if (s != null) return s;
            }
        }
        return null;
    }

    private static String selector(String path, java.util.List<String[]> pairs) {
        boolean dynamic = DYNAMIC_PATH.matcher(path).matches();
        for (String[] p : pairs) {
            String n = p[0].toLowerCase(Locale.ROOT);
            // ?handler= selects a Razor Pages handler on extension-less URLs
            if ((dynamic && SELECTORS.contains(n)) || n.equals("handler")) {
                if (IDENT.matcher(p[1]).matches() && !Text.isUuid(p[1])) return p[0] + "=" + p[1];
            }
        }
        return null;
    }

    private static String graphql(String q, String operationName) {
        Matcher m = GRAPHQL.matcher(q);
        if (m.find()) {
            String name = !Text.blank(operationName) ? operationName : m.group(2) != null ? m.group(2) : m.group(3);
            return name == null ? m.group(1) : m.group(1) + " " + name;
        }
        Matcher s = GRAPHQL_SHORT.matcher(q);
        return s.find() ? "query " + s.group(1) : null;
    }

    private static String clean(String s) {
        String t = s.trim();
        return IDENT.matcher(t).matches() ? t : null;
    }
}
