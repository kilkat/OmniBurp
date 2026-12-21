package com.omniburp.collect;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.Iterator;
import java.util.List;
import java.util.Map;

/** Infers a (JSON-Schema flavoured) OpenAPI schema from sample JSON and merges schemas. */
public final class SchemaInferer {
    private static final int MAX_DEPTH = 8;
    private static final int MAX_PROPS = 200;

    private SchemaInferer() {}

    public static ObjectNode infer(JsonNode n) {
        return infer(n, 0);
    }

    private static ObjectNode infer(JsonNode n, int depth) {
        ObjectNode s = Json.obj();
        if (n == null || n.isNull()) {
            s.put("nullable", true);
            return s;
        }
        if (depth > MAX_DEPTH) {
            s.put("type", "object");
            return s;
        }
        if (n.isObject()) {
            s.put("type", "object");
            ObjectNode props = s.putObject("properties");
            Iterator<Map.Entry<String, JsonNode>> it = n.fields();
            int c = 0;
            while (it.hasNext() && c++ < MAX_PROPS) {
                Map.Entry<String, JsonNode> e = it.next();
                props.set(e.getKey(), infer(e.getValue(), depth + 1));
            }
        } else if (n.isArray()) {
            s.put("type", "array");
            ObjectNode items = null;
            int c = 0;
            for (JsonNode el : n) {
                ObjectNode si = infer(el, depth + 1);
                items = items == null ? si : merge(items, si);
                if (++c >= 5) break;
            }
            s.set("items", items == null ? Json.obj() : items);
        } else if (n.isIntegralNumber()) {
            s.put("type", "integer");
            s.set("example", n);
        } else if (n.isNumber()) {
            s.put("type", "number");
            s.set("example", n);
        } else if (n.isBoolean()) {
            s.put("type", "boolean");
        } else {
            String v = n.asText();
            s.put("type", "string");
            String f = Text.inferFormat(v);
            if (f != null) s.put("format", f);
            s.put("example", Text.truncate(v, 120));
        }
        return s;
    }

    /** Builds an object schema from form fields. */
    public static ObjectNode fromPairs(List<String[]> pairs) {
        ObjectNode s = Json.obj();
        s.put("type", "object");
        ObjectNode props = s.putObject("properties");
        for (String[] p : pairs) {
            ObjectNode ps = Json.obj();
            ps.put("type", Text.inferType(p[1]));
            ps.put("example", Text.truncate(p[1], 120));
            props.set(p[0], ps);
        }
        return s;
    }

    /** Merges b into a copy of a (union of properties, widened types). */
    public static ObjectNode merge(ObjectNode a, ObjectNode b) {
        if (a == null) return b == null ? null : b.deepCopy();
        if (b == null) return a.deepCopy();
        ObjectNode out = a.deepCopy();
        String ta = a.path("type").asText(null);
        String tb = b.path("type").asText(null);
        if (ta == null && tb != null) {
            ObjectNode r = b.deepCopy();
            if (a.path("nullable").asBoolean(false)) r.put("nullable", true);
            return r;
        }
        if (tb == null) {
            if (b.path("nullable").asBoolean(false)) out.put("nullable", true);
            return out;
        }
        if (!ta.equals(tb)) {
            if ((ta.equals("integer") && tb.equals("number")) || (ta.equals("number") && tb.equals("integer"))) {
                out.put("type", "number");
                return out;
            }
            ObjectNode r = Json.obj();
            r.put("type", "string");
            r.put("description", "observed types: " + ta + ", " + tb);
            return r;
        }
        if ("object".equals(ta)) {
            ObjectNode pa = out.has("properties") ? (ObjectNode) out.get("properties") : out.putObject("properties");
            JsonNode pb = b.path("properties");
            Iterator<Map.Entry<String, JsonNode>> it = pb.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                JsonNode existing = pa.get(e.getKey());
                if (existing instanceof ObjectNode eo && e.getValue() instanceof ObjectNode no) {
                    pa.set(e.getKey(), merge(eo, no));
                } else if (existing == null && pa.size() < MAX_PROPS) {
                    pa.set(e.getKey(), e.getValue().deepCopy());
                }
            }
        } else if ("array".equals(ta)) {
            if (a.get("items") instanceof ObjectNode ia && b.get("items") instanceof ObjectNode ib) {
                out.set("items", merge(ia, ib));
            }
        } else if ("string".equals(ta)) {
            String fa = a.path("format").asText(null);
            String fb = b.path("format").asText(null);
            if (fa != null && !fa.equals(fb)) out.remove("format");
        }
        return out;
    }
}
