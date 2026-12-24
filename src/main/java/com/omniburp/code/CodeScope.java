package com.omniburp.code;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.util.Text;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * The part of the captured code an audit is limited to: single units or files, or whatever belongs to certain endpoints. The code
 * of an endpoint is what its response consists of (a page with its scripts, a script with its originals) and every unit that
 * calls it or, in server code, serves it.
 */
public record CodeScope(Set<String> endpointIds, Set<String> fileIds, Set<String> unitIds) {
    /** @param why response, loaded, calls, similar (only the end of the path fits), file or unit */
    public record Pick(CodeUnits.Unit unit, String why, String endpointId) {}

    /** Null when nothing is selected, which means all code. */
    public static CodeScope of(JsonNode n) {
        CodeScope s = new CodeScope(ids(n.path("endpointIds")), ids(n.path("fileIds")), ids(n.path("unitIds")));
        return s.endpointIds.isEmpty() && s.fileIds.isEmpty() && s.unitIds.isEmpty() ? null : s;
    }

    private static Set<String> ids(JsonNode l) {
        Set<String> s = new LinkedHashSet<>();
        l.forEach(x -> s.add(x.asText()));
        return s;
    }

    /** What the operator selected, in words. */
    public List<String> names(CodeBase code, ApiRepository repo) {
        Set<String> l = new LinkedHashSet<>();
        for (String id : endpointIds) {
            Endpoint e = repo.get(id);
            if (e != null) l.add(e.method + " " + e.display());
        }
        for (String id : fileIds) {
            CodeFile f = code.file(id);
            if (f != null) l.add(f.name);
        }
        if (!unitIds.isEmpty()) for (CodeUnits.Unit u : CodeUnits.of(code, f -> true)) if (unitIds.contains(u.id())) l.add(u.name() + " · " + u.file());
        return new ArrayList<>(l);
    }

    /** The units in the order they are audited; also those that need no audit, see {@link CodeUnits.Unit#skip}. */
    public List<Pick> pick(CodeBase code, ApiRepository repo, Predicate<CodeFile> visible) {
        List<CodeUnits.Unit> all = CodeUnits.of(code, visible);
        Map<CodeUnits.Unit, Pick> out = new LinkedHashMap<>();
        for (CodeUnits.Unit u : all) {
            if (unitIds.contains(u.id())) out.put(u, new Pick(u, "unit", null));
            else if (fileIds.contains(u.fileId())) out.put(u, new Pick(u, "file", null));
        }
        List<CodeFile> files = endpointIds.isEmpty() ? List.of() : code.files(visible);
        for (String id : endpointIds) {
            Endpoint e = repo.get(id);
            if (e == null) continue;
            Map<String, String> whole = new LinkedHashMap<>();   // file id → why
            for (CodeFile f : files) if (serves(e, f)) whole.put(f.id, "response");
            Set<String> scripts = new LinkedHashSet<>();
            for (CodeFile f : files) if (whole.containsKey(f.id) && f.lang.equals("html")) scripts(f, scripts);
            for (CodeFile f : files) if (!f.library && f.origin != null && scripts.contains(address(f.name))) whole.putIfAbsent(f.id, "loaded");
            Set<String> calling = callers(e, files, false);
            boolean similar = calling.isEmpty();
            if (similar) calling = callers(e, files, true);
            for (CodeUnits.Unit u : all) {
                if (out.containsKey(u)) continue;
                if (whole.containsKey(u.fileId())) out.put(u, new Pick(u, whole.get(u.fileId()), id));
                else if (calling.contains(u.fileId() + "\n" + u.id())) out.put(u, new Pick(u, similar ? "similar" : "calls", id));
            }
        }
        return all.stream().filter(out::containsKey).map(out::get).toList();
    }

    /** The URL a piece of code was received with, or that of the page or script it was taken from. */
    static String address(String name) {
        return name.replaceFirst(" \\(inline script \\d+\\)$", "").replaceFirst(" → .*", "").replaceFirst("[?#].*", "").replaceFirst("\\.map$", "");
    }

    private static boolean serves(Endpoint e, CodeFile f) {
        if (f.origin == null || !f.origin.equals(e.origin)) return false;
        List<String> names = new ArrayList<>(f.also);
        names.add(f.name);
        for (String n : names) {
            String a = address(n);
            if (a.startsWith(e.origin) && CodeBase.same(a.substring(e.origin.length()), e.path.replaceFirst("\\.map$", ""))) return true;
        }
        return false;
    }

    private static void scripts(CodeFile page, Set<String> out) {
        for (CodeHit h : page.allHits()) {
            if (!h.type().equals("script")) continue;
            try {
                String v = h.value().startsWith("//") ? page.origin.replaceFirst("//.*", "") + h.value() : h.value();
                out.add(URI.create(page.name.replaceAll("[{}]", "").replace(" ", "%20")).resolve(v).toString().replaceFirst("[?#].*", ""));
            } catch (IllegalArgumentException ignored) {
                // not a URL after all
            }
        }
    }

    /** Units with a route of the endpoint; {@code loose} also accepts a route that is only the end of the path, as with a base URL. */
    private static Set<String> callers(Endpoint e, List<CodeFile> files, boolean loose) {
        Set<String> byPath = new LinkedHashSet<>(), byName = new LinkedHashSet<>();
        String host = e.origin.replaceFirst("^\\w+://", "").toLowerCase(java.util.Locale.ROOT);
        for (CodeFile f : files) {
            if (f.library) continue;
            boolean own = f.origin == null || f.origin.equals(e.origin);
            for (CodeHit h : f.allHits()) {
                boolean hit = switch (h.type()) {
                    case "route" -> (h.method() == null || h.method().equals(e.method) || e.webSocket()) && (own || segments(h.value()) > 1)
                            && (loose ? own && ends(e.path, h.value()) : CodeBase.matches(h.value(), e.path));
                    case "host" -> !loose && h.value().startsWith(host + "/") && CodeBase.matches(h.value().substring(host.length()), e.path);
                    default -> false;
                };
                if (!hit) continue;
                CodeUnits.Unit u = CodeUnits.at(f, f.offset(h.line(), h.column()));
                if (u != null) byPath.add(f.id + "\n" + u.id());
            }
            // operations that share one URL are told apart by their name
            if (!loose && e.operation != null && e.operation.matches("[\\w.]{4,80}") && f.text.contains(e.operation)) {
                for (CodeUnits.Unit u : f.units()) if (f.text.substring(u.from(), u.to()).contains(e.operation)) byName.add(f.id + "\n" + u.id());
            }
        }
        return byName.isEmpty() ? byPath : byName;
    }

    private static int segments(String path) {
        int n = 0;
        for (String s : path.split("/")) if (!s.isEmpty() && !s.contains("{")) n++;
        return n;
    }

    /** Whether {@code path} ends with the segments of {@code route}. */
    static boolean ends(String path, String route) {
        String r = route.replaceFirst("[?#].*", "").replaceAll("^/+|/+$", ""), p = path.replaceAll("^/+|/+$", "");
        String[] x = r.split("/"), y = p.split("/");
        if (Text.blank(r) || r.length() < 4 || segments(r) == 0 || x.length >= y.length) return false;
        return CodeBase.same("/" + r, "/" + String.join("/", java.util.Arrays.asList(y).subList(y.length - x.length, y.length)));
    }
}
