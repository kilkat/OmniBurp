package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.AuditStore;
import com.omniburp.code.CodeBase;
import com.omniburp.code.RouteProbe;
import com.omniburp.code.Secrets;
import com.omniburp.collect.ApiRepository;
import com.omniburp.decode.Codecs;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.BodyFormat;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Probes;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * How to test a vulnerability that was found in code. The model describes the requests; here they become packets that can be sent
 * as they are, built on what the browser really sent to the same endpoint. Nothing is sent.
 */
public final class TestExamples {
    /** Of the tool that saves issues. */
    static final String SCHEMA = "{\"type\":\"object\",\"description\":\"the test written out, so that the operator can carry it out as it is\",\"properties\":{"
            + "\"kind\":{\"type\":\"string\",\"enum\":[\"http\",\"browser\",\"none\"],\"description\":\"http: requests to the server; browser: a URL to open or a page to host; none: cannot be tested from outside, 'expected' says what to look at instead\"},"
            + "\"requests\":{\"type\":\"array\",\"description\":\"for http: 1-4 requests in the order they are sent, normally the harmless original first and then the one with the payload. Cookies, tokens and usual headers are added from captured traffic\",\"items\":{\"type\":\"object\",\"properties\":{"
            + "\"label\":{\"type\":\"string\",\"description\":\"what this request is for\"},\"method\":{\"type\":\"string\"},\"path\":{\"type\":\"string\",\"description\":\"path and query with the payload in place and URL-encoded; {name} only for an id you do not know\"},"
            + "\"headers\":{\"type\":\"object\",\"description\":\"only headers that matter for the test; an empty value removes one, e.g. Cookie\",\"additionalProperties\":{\"type\":\"string\"}},\"body\":{\"type\":\"string\",\"description\":\"the complete body\"}},\"required\":[\"method\",\"path\"]}},"
            + "\"url\":{\"type\":\"string\",\"description\":\"for browser: what to open, as /path?query#fragment with the payload in place\"},"
            + "\"html\":{\"type\":\"string\",\"description\":\"for browser: a complete page to host on another site when opening a URL is not enough (message handlers, framing, CSRF)\"},"
            + "\"expected\":{\"type\":\"string\",\"description\":\"what shows that it is vulnerable, and what a safe application does instead\"}},\"required\":[\"kind\",\"expected\"]}";

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{[A-Za-z_$][\\w.-]{0,40}}");
    private static final Pattern MASKED_JSON = Pattern.compile("(\"([\\w.$-]+)\"\\s*:\\s*\")<secret-\\d+>(?=\")"), MASKED_PAIR = Pattern.compile("((?:^|[?&])([\\w.$\\[\\]-]+)=)<secret-\\d+>");
    private static final String UNKNOWN_HOST = "http://TARGET";

    private final OmniBurpCore core;

    public TestExamples(OmniBurpCore core) {
        this.core = core;
    }

    // ------------------------------------------------------------------ what the model gives

    /** Checks a model's example and brings it into shape; the message of a refusal tells the model what to change. */
    static ObjectNode clean(JsonNode g) {
        if (!g.isObject()) throw new IllegalArgumentException("Every issue needs an 'example': {kind, requests | url | html, expected}, the test written out so that it can be repeated");
        String kind = g.path("kind").asText("").toLowerCase(Locale.ROOT);
        if (!Set.of("http", "browser", "none").contains(kind)) kind = !g.path("requests").isEmpty() ? "http" : g.hasNonNull("url") || g.hasNonNull("html") ? "browser" : "none";
        ObjectNode o = Json.obj().put("kind", kind);
        if (kind.equals("http")) {
            ArrayNode rs = o.putArray("requests");
            for (JsonNode r : g.path("requests")) if (rs.size() < 4) rs.add(request(r));
            if (rs.isEmpty()) throw new IllegalArgumentException("example.requests needs at least one request with method and path");
        }
        if (kind.equals("browser")) {
            if (!g.path("url").asText("").isBlank()) o.put("url", mask(g, "url", 4000).trim().replaceAll("[\\r\\n]+", ""));
            if (!g.path("html").asText("").isBlank()) o.put("html", mask(g, "html", 20_000));
            if (o.size() == 1) throw new IllegalArgumentException("example of kind browser needs the url to open or the html of a page");
        }
        return o.put("expected", mask(g, "expected", 3000));
    }

    private static String mask(JsonNode g, String k, int max) {
        return Secrets.mask(Text.truncate(g.path(k).asText(""), max));
    }

    private static ObjectNode request(JsonNode r) {
        String method = r.path("method").asText("GET").trim().toUpperCase(Locale.ROOT), path = r.path("path").asText("").trim();
        if (!method.matches("[A-Z]{3,20}")) throw new IllegalArgumentException("example.requests: invalid method " + Text.truncate(method, 40));
        if (path.isEmpty()) throw new IllegalArgumentException("example.requests: path is missing");
        ObjectNode o = Json.obj().put("method", method).put("path", Secrets.mask(target(Text.truncate(path, 8000))));
        if (!r.path("label").asText("").isBlank()) o.put("label", mask(r, "label", 200));
        ObjectNode hs = Json.obj();
        r.path("headers").fields().forEachRemaining(h -> {
            String n = h.getKey().trim(), v = h.getValue().asText("").replaceAll("[\\r\\n]+", " ").trim();
            // credentials come from the captured request
            if (hs.size() < 20 && n.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}") && !n.matches("(?i)content-length|connection|" + ApiRepository.TOOL_HEADER) && !v.contains("<secret-")) hs.put(n, Secrets.mask(Text.truncate(v, 4000)));
        });
        if (!hs.isEmpty()) o.set("headers", hs);
        JsonNode body = r.path("body");
        String b = body.isContainerNode() ? Json.write(body) : body.asText("");
        if (!b.isEmpty()) o.put("body", Secrets.mask(Text.truncate(b, 40_000)));
        return o;
    }

    /** A request target: without scheme and host, and with everything encoded that would break the request line. */
    static String target(String path) {
        String p = path.replaceFirst("^(?i)(?:https?|wss?)://[^/?#]*", "").replaceFirst("#.*$", "");
        if (!p.startsWith("/")) p = "/" + p;
        StringBuilder sb = new StringBuilder();
        Matcher m = PLACEHOLDER.matcher(p);
        for (int i = 0; i < p.length(); ) {
            if (p.charAt(i) == '{' && m.region(i, p.length()).lookingAt()) {
                sb.append(m.group());
                i = m.end();
                continue;
            }
            if (p.startsWith("<secret-", i) && p.indexOf('>', i) > 0) {
                int e = p.indexOf('>', i) + 1;
                sb.append(p, i, e);
                i = e;
                continue;
            }
            int c = p.codePointAt(i);
            i += Character.charCount(c);
            if (c > 0x20 && c < 0x7f && "\"<>\\^`{|}".indexOf(c) < 0) sb.appendCodePoint(c);
            else for (byte x : new String(Character.toChars(c)).getBytes(java.nio.charset.StandardCharsets.UTF_8)) sb.append(String.format("%%%02X", x));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ packets

    /** A request that can be sent: where to, and the raw packet. {@code captured}: its headers and session are real. */
    private record Packet(String label, String origin, RawRequest request, boolean captured, boolean socket) {}

    /** The test of an issue, ready to use: raw packets with their curl commands, or what to do in a browser. Null when nothing is known. */
    public ObjectNode view(AuditStore.Issue i) {
        ObjectNode ex = i.example;
        boolean own = ex != null;
        List<Packet> packets;
        String url = null;
        if (own && !ex.path("kind").asText().equals("http")) {
            packets = List.of();
            if (ex.hasNonNull("url")) url = page(i, ex.path("url").asText());
        } else if (own) {
            packets = packets(i, ex.path("requests"));
        } else {
            // saved by an earlier version, or by a tool that gives no example
            if (i.payload.trim().startsWith("#")) url = page(i, "/" + i.payload.trim());
            packets = url != null ? List.of() : derive(i);
            if (url == null && packets.isEmpty()) return null;
        }
        ObjectNode o = Json.obj().put("kind", own ? ex.path("kind").asText() : url != null ? "browser" : "http").put("derived", !own).put("expected", own ? ex.path("expected").asText() : "");
        if (url != null) o.put("url", url);
        if (own && ex.hasNonNull("html")) o.put("html", ex.path("html").asText().replace(UNKNOWN_HOST, or(origin(i, null), UNKNOWN_HOST)));
        ArrayNode a = o.putArray("requests");
        for (Packet p : packets) {
            program(p.request);
            String raw = p.request.toRaw();
            ObjectNode n = a.addObject().put("label", p.label).put("url", p.origin + p.request.target).put("captured", p.captured).put("incomplete", raw.contains("<secret-") || p.origin.equals(UNKNOWN_HOST));
            if (p.socket) n.put("message", p.request.body).put("url", p.origin.replaceFirst("^http", "ws") + p.request.target);
            else n.put("raw", raw).put("curl", ReportWriter.curl(p.origin, raw));
        }
        return o;
    }

    /** The same with credentials hidden, for reports. */
    public ObjectNode masked(AuditStore.Issue i, Redactor redactor) {
        ObjectNode o = view(i);
        if (o == null) return null;
        for (JsonNode r : o.path("requests")) {
            ObjectNode n = (ObjectNode) r;
            String origin = n.path("url").asText().replaceFirst("^(\\w+://[^/?#]+).*", "$1");
            if (n.has("raw")) {
                String raw = Secrets.mask(redactor.message(origin, n.path("raw").asText()));
                n.put("raw", raw).put("curl", ReportWriter.curl(origin, raw));
            } else n.put("message", Secrets.mask(redactor.text(origin, n.path("message").asText())));
            n.put("url", Secrets.mask(redactor.text(origin, n.path("url").asText())));
        }
        String site = Text.nz(origin(i, null));
        for (String k : List.of("url", "html", "expected")) if (o.hasNonNull(k)) o.put(k, Secrets.mask(redactor.text(site, o.path(k).asText())));
        return o;
    }

    /** Opens one of the requests in Burp Repeater. */
    public void toRepeater(AuditStore.Issue i, int index) {
        if (core.repeater == null) throw new IllegalStateException("Burp Repeater is only available inside Burp Suite");
        ObjectNode o = view(i);
        JsonNode r = o == null ? null : o.path("requests").get(index);
        if (r == null || !r.has("raw")) throw new IllegalArgumentException("There is no such request");
        java.net.URI u = java.net.URI.create(r.path("url").asText().replaceFirst("^(\\w+://[^/?#]+).*", "$1"));
        boolean tls = "https".equalsIgnoreCase(u.getScheme());
        core.repeater.open(u.getHost(), u.getPort() > 0 ? u.getPort() : tls ? 443 : 80, tls, r.path("raw").asText(), Text.truncate(i.title, 40) + (o.path("requests").size() > 1 ? " " + (index + 1) : ""));
    }

    private String origin(AuditStore.Issue i, String path) {
        if (i.site != null && i.site.startsWith("http")) return i.site;
        Endpoint e = i.endpointId == null ? null : core.repo.get(i.endpointId);
        if (e != null) return e.origin;
        // code of the local folder: the site that has such a path
        List<String> l = path == null ? List.of() : core.repo.endpoints().stream().filter(x -> CodeBase.matches(path, x.path)).map(x -> x.origin).distinct().toList();
        if (l.isEmpty()) l = core.repo.endpoints().stream().filter(x -> Boolean.TRUE.equals(x.inScope)).map(x -> x.origin).distinct().toList();
        return l.size() == 1 ? l.get(0) : null;
    }

    private String page(AuditStore.Issue i, String url) {
        if (url.matches("(?i)^(https?|data|javascript):.*")) return url;
        return or(origin(i, null), UNKNOWN_HOST) + (url.startsWith("/") ? "" : "/") + url;
    }

    private List<Packet> packets(AuditStore.Issue i, JsonNode requests) {
        List<Packet> out = new ArrayList<>();
        for (JsonNode r : requests) {
            String method = r.path("method").asText(), path = r.path("path").asText();
            String origin = origin(i, path);
            Endpoint e = origin == null ? null : captured(i, origin, method, path);
            String target = origin == null ? path : core.probe.fill(origin, path);
            RawRequest x;
            boolean captured = true, socket = e != null && e.webSocket();
            if (e != null) {
                x = base(e);
                x.method = method;
                x.target = target;
                if (r.hasNonNull("body")) body(x, r.path("body").asText());
            } else {
                Endpoint donor = origin == null ? null : core.probe.donor(origin);
                captured = donor != null;
                x = donor != null ? RouteProbe.request(donor, method, target, null, r.path("body").asText("")) : plain(origin, method, target, r.path("body").asText(""));
            }
            RawRequest y = x;
            r.path("headers").fields().forEachRemaining(h -> {
                if (h.getValue().asText().isEmpty()) y.removeHeader(h.getKey());
                else y.setHeader(h.getKey(), h.getValue().asText());
            });
            reveal(y, e);
            out.add(new Packet(r.path("label").asText(""), origin == null ? UNKNOWN_HOST : origin, y, captured, socket));
        }
        return out;
    }

    /** Headers a bug bounty program asks for on every request. */
    private void program(RawRequest r) {
        for (var h : core.settings.programHeaders()) r.setHeader(h.name, h.value);
    }

    /** The endpoint a request goes to, with its captured requests. */
    private Endpoint captured(AuditStore.Issue i, String origin, String method, String path) {
        String p = path.replaceFirst("\\?.*", "");
        return core.repo.endpoints().stream().filter(e -> e.origin.equals(origin) && (e.method.equals(method) || e.webSocket()) && CodeBase.matches(p, e.path))
                .sorted(java.util.Comparator.comparing(e -> !e.id.equals(i.endpointId))).map(e -> core.repo.get(e.id)).filter(e -> e != null && e.latest() != null).findFirst().orElse(null);
    }

    private static RawRequest base(Endpoint e) {
        RawRequest r = InsertionPoints.baseRequest(e).copy();
        r.version = "HTTP/1.1";
        // conditional requests would be answered with 304 and nothing to look at
        for (String h : List.of("Content-Length", "If-None-Match", "If-Modified-Since", "Range", ApiRepository.TOOL_HEADER)) r.removeHeader(h);
        return r;
    }

    private static void body(RawRequest r, String body) {
        String type = Text.nz(r.header("Content-Type")).toLowerCase(Locale.ROOT);
        boolean json = BodyFormat.json(body) != null, form = !json && body.matches("(?s)[\\w.%\\[\\]-]+=.*");
        if (type.isEmpty() || json && type.contains("urlencoded") || form && type.contains("json")) r.setHeader("Content-Type", json ? "application/json" : "application/x-www-form-urlencoded");
        r.body = body;
    }

    private static RawRequest plain(String origin, String method, String target, String body) {
        RawRequest r = new RawRequest();
        r.method = method;
        r.target = target;
        r.setHeader("Host", or(origin, UNKNOWN_HOST).replaceFirst("^\\w+://", ""));
        r.setHeader("Accept", "*/*");
        if (!body.isEmpty()) body(r, body);
        return r;
    }

    /** The model saw credentials only as placeholders; fields of the captured request get their value back. */
    private static void reveal(RawRequest r, Endpoint e) {
        if (e == null || !(r.target + r.body).contains("<secret-")) return;
        List<InsertionPoint> known = InsertionPoints.compute(e);
        r.target = reveal(MASKED_PAIR, r.target, known, true);
        r.body = reveal(MASKED_PAIR, reveal(MASKED_JSON, r.body, known, false), known, true);
    }

    private static String reveal(Pattern p, String s, List<InsertionPoint> known, boolean encode) {
        return p.matcher(s).replaceAll(m -> {
            String v = known.stream().filter(k -> last(k.name).equalsIgnoreCase(m.group(2)) && k.location != ParamLocation.HEADER).map(k -> k.original).findFirst().orElse(null);
            if (v == null) return Matcher.quoteReplacement(m.group());
            String json = Json.write(v);
            return Matcher.quoteReplacement(m.group(1) + (encode ? Codecs.urlEncode(v) : json.substring(1, json.length() - 1)));
        });
    }

    private static String or(String s, String otherwise) {
        return Text.blank(s) ? otherwise : s;
    }

    private static String last(String name) {
        return name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('#')) + 1);
    }

    // ------------------------------------------------------------------ without an example

    /** The captured request, and the same with the payload in the parameter the text of the issue speaks of. */
    private List<Packet> derive(AuditStore.Issue i) {
        Matcher m = Pattern.compile("^\\s*(?:([A-Z]{3,10})\\s+)?(?:\\w+://[^/\\s]+)?(/\\S*)").matcher(i.route);
        boolean route = m.find();
        String path = route ? target(m.group(2)) : null, method = route ? m.group(1) : null, origin = origin(i, path);
        if (origin == null) return List.of();
        Endpoint e = i.endpointId == null ? null : core.repo.get(i.endpointId);
        if (e == null && route) e = captured(i, origin, or(method, "GET"), path);
        List<Packet> out = new ArrayList<>();
        if (e == null || e.latest() == null) {
            Endpoint donor = route ? core.probe.donor(origin) : null;
            if (donor == null) return List.of();
            String t = core.probe.fill(origin, path);
            // a route written as /search?q= ends where the value goes
            boolean open = t.endsWith("=") && !i.payload.isBlank();
            out.add(new Packet("", origin, RouteProbe.request(donor, or(method, "GET"), open ? t + "1" : t, null, ""), true, false));
            if (open) out.add(new Packet("", origin, RouteProbe.request(donor, or(method, "GET"), t + Codecs.urlEncode(i.payload), null, ""), true, false));
            return out;
        }
        RawRequest base = base(e);
        out.add(new Packet("", e.origin, base, true, e.webSocket()));
        if (i.payload.isBlank()) return out;
        String text = i.payload + "\n" + i.test + "\n" + i.flow + "\n" + i.route + "\n" + i.detail;
        // "name=value" names its parameter itself
        Matcher pair = Pattern.compile("(?s)^\\??([\\w.\\[\\]-]{1,60})=(.+)$").matcher(i.payload.trim());
        List<InsertionPoint> points = InsertionPoints.compute(e).stream().filter(p -> p.location != ParamLocation.HEADER && p.location != ParamLocation.COOKIE && !p.name.startsWith("segment")).toList();
        InsertionPoint at = pair.find() ? points.stream().filter(p -> last(p.name).equals(pair.group(1))).findFirst().orElse(null) : null;
        String value = at != null ? pair.group(2) : i.payload;
        if (at == null) at = points.stream().filter(p -> last(p.name).length() > 1 && Pattern.compile("(?<![\\w$])" + Pattern.quote(last(p.name)) + "(?![\\w$])").matcher(text).find()).findFirst().orElse(points.size() == 1 ? points.get(0) : null);
        if (at == null) return out;
        RawRequest attack = Probes.inject(base, at, value);
        out.add(new Packet(at.key, e.origin, attack, true, e.webSocket()));
        return out;
    }
}
