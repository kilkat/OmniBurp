package com.omniburp.fuzz;

import com.fasterxml.jackson.core.JsonPointer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.PathTemplater;
import com.omniburp.model.Endpoint;
import com.omniburp.model.Header;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.BodyFormat;
import com.omniburp.net.RawRequest;
import com.omniburp.net.WsExchange;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/** Computes insertion points for an endpoint and renders request templates with payload markers. */
public final class InsertionPoints {
    public static final String PREVIEW_MARKER = "${fuzz}";
    private static final Set<String> SKIP_HEADERS = Set.of(
            "host", "content-length", "connection", "cookie", "accept-encoding", "keep-alive", "te",
            "upgrade-insecure-requests", "priority", "transfer-encoding", "upgrade", ApiRepository.TOOL_HEADER.toLowerCase(Locale.ROOT),
            WsExchange.PRELUDE_HEADER.toLowerCase(Locale.ROOT));

    private InsertionPoints() {}

    public static RawRequest baseRequest(Endpoint ep) {
        Endpoint.Sample s = ep.latest();
        if (s == null) throw new IllegalStateException("Endpoint has no captured request");
        return RawRequest.parse(s.request);
    }

    public static List<InsertionPoint> compute(Endpoint ep) {
        RawRequest r = baseRequest(ep);
        List<InsertionPoint> out = new ArrayList<>();
        // PATH: placeholders of the template, plus the last literal segment (useful for content discovery)
        String[] tpl = ep.path.split("/", -1);
        String[] segs = r.path().split("/", -1);
        for (int i = 1; i < tpl.length && i < segs.length; i++) {
            if (PathTemplater.isPlaceholder(tpl[i])) {
                InsertionPoint p = new InsertionPoint(ParamLocation.PATH, tpl[i].substring(1, tpl[i].length() - 1), RawRequest.decode(segs[i]));
                p.index = i;
                p.idLike = true;
                out.add(p);
            }
        }
        for (int i = segs.length - 1; i >= 1; i--) {
            if (i < tpl.length && !PathTemplater.isPlaceholder(tpl[i]) && !segs[i].isEmpty()) {
                InsertionPoint p = new InsertionPoint(ParamLocation.PATH, "segment" + i, RawRequest.decode(segs[i]));
                p.index = i;
                out.add(p);
                break;
            }
        }
        Set<String> seenQuery = new java.util.HashSet<>();
        for (String[] q : RawRequest.parsePairs(r.query())) {
            if (!seenQuery.add(q[0])) continue;
            InsertionPoint p = new InsertionPoint(ParamLocation.QUERY, q[0], q[1]);
            p.idLike = isIdLike(q[0], q[1]);
            out.add(p);
        }
        for (Header h : r.headers) {
            String n = h.name.toLowerCase(Locale.ROOT);
            if (SKIP_HEADERS.contains(n) || n.startsWith("sec-")) continue;
            out.add(new InsertionPoint(ParamLocation.HEADER, h.name, h.value));
        }
        for (var c : r.cookies().entrySet()) {
            InsertionPoint p = new InsertionPoint(ParamLocation.COOKIE, c.getKey(), c.getValue());
            // Session cookies are credentials, not resource ids: swapping them is session replay, which IDOR covers separately.
            p.idLike = !com.omniburp.collect.AuthDetector.SESSION_COOKIE.matcher(c.getKey()).matches() && isIdLike(c.getKey(), c.getValue());
            out.add(p);
        }
        if (r.body != null && !r.body.isEmpty()) {
            JsonNode json = BodyFormat.json(r.body);
            BodyFormat.Type type = BodyFormat.of(r);
            if (json != null) {
                List<String[]> leaves = new ArrayList<>();
                leaves(json, "", leaves, 0);
                for (String[] l : leaves) {
                    InsertionPoint p = new InsertionPoint(ParamLocation.BODY, l[0], l[1]);
                    p.idLike = isIdLike(lastSeg(l[0]), l[1]);
                    out.add(p);
                    if (l[0].endsWith("/query")) {
                        for (BodyFormat.Field f : BodyFormat.graphqlArgs(l[1])) {
                            InsertionPoint a = new InsertionPoint(ParamLocation.BODY, l[0] + "#" + f.name(), f.value());
                            a.idLike = isIdLike(f.name(), f.value());
                            out.add(a);
                        }
                    }
                }
            } else if (type == BodyFormat.Type.MULTIPART || type == BodyFormat.Type.XML) {
                for (BodyFormat.Field f : BodyFormat.fields(r)) {
                    InsertionPoint p = new InsertionPoint(ParamLocation.BODY, f.name(), f.value());
                    p.idLike = isIdLike(lastSeg(f.name()), f.value());
                    out.add(p);
                }
            } else if (type == BodyFormat.Type.FORM) {
                for (String[] f : RawRequest.parsePairs(r.body.trim())) {
                    InsertionPoint p = new InsertionPoint(ParamLocation.BODY, f[0], f[1]);
                    p.idLike = isIdLike(f[0], f[1]);
                    out.add(p);
                }
            } else if (printable(r.body)) {
                out.add(new InsertionPoint(ParamLocation.BODY, BodyFormat.RAW_FIELD, Text.truncate(r.body, 400)));
            }
        }
        return out;
    }

    private static boolean printable(String s) {
        int n = Math.min(s.length(), 2000);
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if ((c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == '\uFFFD') return false;
        }
        return true;
    }

    private static String lastSeg(String pointer) {
        int i = pointer.lastIndexOf('/');
        return i >= 0 ? pointer.substring(i + 1) : pointer;
    }

    static boolean isIdLike(String name, String value) {
        return ApiRepository.ID_NAME.matcher(name).find() || Text.isInteger(value) || Text.isUuid(value);
    }

    private static void leaves(JsonNode n, String ptr, List<String[]> out, int depth) {
        if (depth > 6 || out.size() > 200) return;
        if (n.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> it = n.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                leaves(e.getValue(), ptr + "/" + e.getKey().replace("~", "~0").replace("/", "~1"), out, depth + 1);
            }
        } else if (n.isArray()) {
            for (int i = 0; i < n.size() && i < 3; i++) leaves(n.get(i), ptr + "/" + i, out, depth + 1);
        } else if (!ptr.isEmpty()) {
            out.add(new String[]{ptr, n.isNull() ? "null" : n.asText()});
        }
    }

    /**
     * Renders the base request with each selected point replaced by {@code marker.apply(point)}.
     * Content-Length and Accept-Encoding are dropped (the client recomputes / we want plain bodies),
     * and the tool header is added so the collector ignores the generated traffic.
     */
    public static String render(RawRequest base, List<InsertionPoint> points, Function<InsertionPoint, String> marker, String toolName) {
        RawRequest r = base.copy();
        r.version = "HTTP/1.1";
        r.removeHeader("Content-Length");
        r.removeHeader("Accept-Encoding");
        r.removeHeader("Connection");
        r.removeHeader(ApiRepository.TOOL_HEADER);
        // path
        String[] segs = r.path().split("/", -1);
        boolean pathChanged = false;
        for (InsertionPoint p : points) {
            if (p.location == ParamLocation.PATH && p.index > 0 && p.index < segs.length) {
                segs[p.index] = marker.apply(p);
                pathChanged = true;
            }
        }
        String path = pathChanged ? String.join("/", segs) : r.path();
        // query
        String query = r.query();
        Map<String, InsertionPoint> qp = byName(points, ParamLocation.QUERY);
        if (!qp.isEmpty() && query != null) {
            StringBuilder sb = new StringBuilder();
            java.util.Set<String> done = new java.util.HashSet<>();
            for (String[] q : RawRequest.parsePairs(query)) {
                if (sb.length() > 0) sb.append('&');
                InsertionPoint p = qp.get(q[0]);
                if (p != null && done.add(q[0])) sb.append(q[2]).append('=').append(marker.apply(p));
                else sb.append(q[2]).append(q[3].isEmpty() && !query.contains(q[2] + "=") ? "" : "=" + q[3]);
            }
            query = sb.toString();
        }
        r.setPathAndQuery(path, query);
        // headers
        for (InsertionPoint p : points) if (p.location == ParamLocation.HEADER) r.setHeader(p.name, marker.apply(p));
        // cookies
        Map<String, InsertionPoint> cp = byName(points, ParamLocation.COOKIE);
        if (!cp.isEmpty()) {
            Map<String, String> cookies = new LinkedHashMap<>(r.cookies());
            cp.forEach((n, p) -> cookies.put(n, marker.apply(p)));
            r.setCookies(cookies);
        }
        // body
        List<InsertionPoint> bp = points.stream().filter(p -> p.location == ParamLocation.BODY).toList();
        if (!bp.isEmpty() && r.body != null && !r.body.isEmpty()) {
            JsonNode json = BodyFormat.json(r.body);
            BodyFormat.Type type = BodyFormat.of(r);
            if (json != null) {
                r.body = BodyFormat.framePrefix(r.body) + renderJson(json, bp, marker);
            } else if (type == BodyFormat.Type.MULTIPART || type == BodyFormat.Type.XML) {
                Map<String, String> values = new LinkedHashMap<>();
                for (InsertionPoint p : bp) values.put(p.name, marker.apply(p));
                r.body = BodyFormat.replace(r.header("Content-Type"), r.body, values);
            } else if (type != BodyFormat.Type.FORM) {
                for (InsertionPoint p : bp) if (p.name.equals(BodyFormat.RAW_FIELD)) r.body = marker.apply(p);
            } else {
                Map<String, InsertionPoint> fp = byName(bp, ParamLocation.BODY);
                StringBuilder sb = new StringBuilder();
                for (String[] f : RawRequest.parsePairs(r.body.trim())) {
                    if (sb.length() > 0) sb.append('&');
                    InsertionPoint p = fp.get(f[0]);
                    sb.append(f[2]).append('=').append(p != null ? marker.apply(p) : f[3]);
                }
                r.body = sb.toString();
            }
        }
        if (toolName != null) r.setHeader(ApiRepository.TOOL_HEADER, toolName);
        return r.toRaw(false);
    }

    private static String renderJson(JsonNode json, List<InsertionPoint> points, Function<InsertionPoint, String> marker) {
        JsonNode copy = json.deepCopy();
        Map<String, String[]> tokens = new LinkedHashMap<>();
        int n = 0;
        // GraphQL literals live inside the document string: cut them out by offset, last one first
        Map<String, List<InsertionPoint>> inDocument = new LinkedHashMap<>();
        for (InsertionPoint p : points) {
            int h = p.name.indexOf('#');
            if (h > 0) inDocument.computeIfAbsent(p.name.substring(0, h), k -> new ArrayList<>()).add(p);
        }
        for (var e : inDocument.entrySet()) {
            JsonPointer ptr = JsonPointer.compile(e.getKey());
            String doc = copy.at(ptr).asText("");
            if (!(copy.at(ptr.head()) instanceof ObjectNode o)) continue;
            StringBuilder sb = new StringBuilder(doc);
            List<BodyFormat.Field> args = BodyFormat.graphqlArgs(doc);
            for (int i = args.size() - 1; i >= 0; i--) {
                BodyFormat.Field f = args.get(i);
                for (InsertionPoint p : e.getValue()) {
                    if (!p.name.substring(p.name.indexOf('#') + 1).equals(f.name())) continue;
                    String token = "__OMNIBURP_MARK_" + (n++) + "__";
                    sb.replace(f.start(), f.end(), token);
                    tokens.put(token, new String[]{marker.apply(p), "true"});
                }
            }
            o.set(ptr.last().getMatchingProperty(), TextNode.valueOf(sb.toString()));
        }
        for (InsertionPoint p : points) {
            if (p.name.indexOf('#') > 0 && inDocument.containsKey(p.name.substring(0, p.name.indexOf('#')))) continue;
            String token = "__OMNIBURP_MARK_" + (n++) + "__";
            JsonPointer ptr = JsonPointer.compile(p.name);
            JsonNode parent = copy.at(ptr.head());
            String last = ptr.last().getMatchingProperty();
            boolean textual;
            if (parent instanceof ObjectNode o) {
                JsonNode old = o.get(last);
                textual = old == null || old.isTextual();
                o.set(last, TextNode.valueOf(token));
            } else if (parent instanceof ArrayNode a) {
                int idx = ptr.last().getMatchingIndex();
                if (idx < 0 || idx >= a.size()) continue;
                textual = a.get(idx).isTextual();
                a.set(idx, TextNode.valueOf(token));
            } else {
                continue;
            }
            tokens.put(token, new String[]{marker.apply(p), String.valueOf(textual)});
        }
        String s = Json.write(copy);
        for (var e : tokens.entrySet()) {
            boolean textual = Boolean.parseBoolean(e.getValue()[1]);
            // non-string originals are emitted unquoted so numeric ids stay numeric
            s = textual ? s.replace(e.getKey(), e.getValue()[0]) : s.replace("\"" + e.getKey() + "\"", e.getValue()[0]);
        }
        return s;
    }

    private static Map<String, InsertionPoint> byName(List<InsertionPoint> points, ParamLocation loc) {
        Map<String, InsertionPoint> m = new LinkedHashMap<>();
        for (InsertionPoint p : points) if (p.location == loc) m.put(p.name, p);
        return m;
    }
}
