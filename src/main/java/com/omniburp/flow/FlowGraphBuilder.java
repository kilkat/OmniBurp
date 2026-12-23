package com.omniburp.flow;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.model.CallLog;
import com.omniburp.model.Endpoint;
import com.omniburp.util.Json;

import java.net.URI;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds the call graph:
 * <ul>
 *   <li>page → API edges from the Referer header (page nodes are page URLs without query)</li>
 *   <li>API → API edges for consecutive API calls in the same session within a time window</li>
 *   <li>host → API edges for API calls with no Referer (direct / mobile / script clients)</li>
 * </ul>
 */
public final class FlowGraphBuilder {
    private FlowGraphBuilder() {}

    /** Graph options. */
    public static class Options {
        public String host;          // only nodes touching this host
        public String endpointId;    // ego-graph around this endpoint
        public int depth = 2;
        public long windowMs = 3000;
        public int minCount = 1;
        public int maxNodes = 400;
    }

    public static ObjectNode build(List<CallLog> calls, List<Endpoint> endpoints, Options opt) {
        Map<String, Endpoint> epById = new HashMap<>();
        for (Endpoint e : endpoints) epById.put(e.id, e);

        Map<String, ObjectNode> nodes = new LinkedHashMap<>();
        Map<String, ObjectNode> edges = new LinkedHashMap<>();
        Map<String, CallLog> lastApiBySession = new HashMap<>();

        for (CallLog c : calls) {
            if ("page".equals(c.kind)) {
                String pid = "page:" + c.origin + c.path;
                ObjectNode n = node(nodes, pid, "page", shortPage(c.origin + c.path), c.host);
                n.put("url", c.origin + c.path);
                inc(n);
                if (c.referer != null && !c.referer.equals(c.origin + c.path)) {
                    String rid = "page:" + c.referer;
                    ObjectNode rn = node(nodes, rid, "page", shortPage(c.referer), hostOf(c.referer));
                    rn.put("url", c.referer);
                    edge(edges, rid, pid, "navigate");
                }
                continue;
            }
            Endpoint ep = epById.get(c.endpointId);
            if (ep == null) continue;
            String aid = "api:" + ep.id;
            ObjectNode an = node(nodes, aid, "api", ep.method + " " + ep.display(), ep.host);
            an.put("endpointId", ep.id);
            an.put("method", ep.method);
            an.put("path", ep.path);
            inc(an);
            if (c.referer != null) {
                String pid = "page:" + c.referer;
                ObjectNode pn = node(nodes, pid, "page", shortPage(c.referer), hostOf(c.referer));
                pn.put("url", c.referer);
                edge(edges, pid, aid, "referer");
            } else {
                String hid = "host:" + ep.host;
                node(nodes, hid, "host", ep.host, ep.host);
                edge(edges, hid, aid, "direct");
            }
            CallLog prev = lastApiBySession.get(c.sessionTag);
            if (prev != null && prev.endpointId != null && !prev.endpointId.equals(c.endpointId)
                    && c.ts - prev.ts >= 0 && c.ts - prev.ts <= opt.windowMs) {
                edge(edges, "api:" + prev.endpointId, aid, "chain");
            }
            lastApiBySession.put(c.sessionTag, c);
        }

        // filters
        Set<String> keep = new HashSet<>(nodes.keySet());
        if (opt.host != null && !opt.host.isBlank()) {
            Set<String> hostNodes = new HashSet<>();
            nodes.forEach((id, n) -> {
                if (opt.host.equalsIgnoreCase(n.path("host").asText())) hostNodes.add(id);
            });
            Set<String> k = new HashSet<>(hostNodes);
            for (ObjectNode e : edges.values()) {
                String s = e.path("source").asText(), t = e.path("target").asText();
                if (hostNodes.contains(t) && !"chain".equals(e.path("kind").asText())) k.add(s);
            }
            keep.retainAll(k);
        }
        if (opt.endpointId != null && !opt.endpointId.isBlank()) {
            String start = "api:" + opt.endpointId;
            Set<String> ego = new HashSet<>();
            ArrayDeque<String[]> q = new ArrayDeque<>();
            q.add(new String[]{start, "0"});
            ego.add(start);
            while (!q.isEmpty()) {
                String[] cur = q.poll();
                int d = Integer.parseInt(cur[1]);
                if (d >= opt.depth) continue;
                for (ObjectNode e : edges.values()) {
                    String s = e.path("source").asText(), t = e.path("target").asText();
                    String other = s.equals(cur[0]) ? t : t.equals(cur[0]) ? s : null;
                    if (other != null && ego.add(other)) q.add(new String[]{other, String.valueOf(d + 1)});
                }
            }
            keep.retainAll(ego);
        }

        ObjectNode out = Json.obj();
        ArrayNode ns = out.putArray("nodes");
        ArrayNode es = out.putArray("edges");
        int count = 0;
        Set<String> emitted = new HashSet<>();
        for (var e : nodes.entrySet()) {
            if (!keep.contains(e.getKey())) continue;
            if (count++ >= opt.maxNodes) {
                out.put("truncated", true);
                break;
            }
            emitted.add(e.getKey());
            ns.addObject().set("data", e.getValue());
        }
        for (ObjectNode e : edges.values()) {
            if (e.path("count").asInt() < opt.minCount) continue;
            if (emitted.contains(e.path("source").asText()) && emitted.contains(e.path("target").asText())) {
                es.addObject().set("data", e);
            }
        }
        Set<String> hosts = new java.util.TreeSet<>();
        for (Endpoint e : endpoints) hosts.add(e.host);
        out.set("hosts", Json.valueToTree(hosts));
        out.put("totalNodes", nodes.size());
        out.put("totalEdges", edges.size());
        return out;
    }

    private static ObjectNode node(Map<String, ObjectNode> nodes, String id, String kind, String label, String host) {
        return nodes.computeIfAbsent(id, k -> {
            ObjectNode n = Json.obj();
            n.put("id", id);
            n.put("kind", kind);
            n.put("label", label);
            n.put("host", host);
            n.put("count", 0);
            return n;
        });
    }

    private static void inc(ObjectNode n) {
        n.put("count", n.path("count").asInt() + 1);
    }

    private static void edge(Map<String, ObjectNode> edges, String s, String t, String kind) {
        String id = kind + ":" + s + "->" + t;
        ObjectNode e = edges.computeIfAbsent(id, k -> {
            ObjectNode n = Json.obj();
            n.put("id", id);
            n.put("source", s);
            n.put("target", t);
            n.put("kind", kind);
            n.put("count", 0);
            return n;
        });
        e.put("count", e.path("count").asInt() + 1);
    }

    private static String hostOf(String url) {
        try {
            return URI.create(url).getHost();
        } catch (Exception e) {
            return "";
        }
    }

    private static String shortPage(String url) {
        try {
            URI u = URI.create(url);
            String p = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            return u.getHost() + p;
        } catch (Exception e) {
            return url;
        }
    }
}
