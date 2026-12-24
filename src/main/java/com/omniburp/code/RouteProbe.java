package com.omniburp.code;

import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.idor.Similarity;
import com.omniburp.model.Endpoint;
import com.omniburp.model.Header;
import com.omniburp.net.HttpSender;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Requests routes that were found in code but never seen in traffic, and adds the ones that exist to the endpoints. */
public final class RouteProbe {
    /** {@code verdict}: exists, missing or same-as-unknown (the server answers every unknown path like this). */
    public record Result(String verdict, String endpointId, String request, RawResponse response, int requests) {}

    private final ApiRepository repo;
    private final HttpSender sender;
    /** Response to a path that cannot exist, per origin and method. */
    private final Map<String, RawResponse> unknown = new ConcurrentHashMap<>();

    public RouteProbe(ApiRepository repo, HttpSender sender) {
        this.repo = repo;
        this.sender = sender;
    }

    /** The captured request whose session is borrowed: the latest authenticated one on the origin. */
    public Endpoint donor(String origin) {
        // listed endpoints come without their samples, so each candidate is looked up
        return repo.endpoints().stream().filter(e -> e.origin.equals(origin) && !e.webSocket())
                .sorted(Comparator.comparing((Endpoint e) -> e.authHits > 0).thenComparingLong(e -> e.lastSeen).reversed())
                .map(e -> repo.get(e.id)).filter(e -> e != null && e.latest() != null).findFirst().orElse(null);
    }

    /** A request for another path with the session of a captured one. */
    public static RawRequest request(Endpoint donor, String method, String target, String type, String body) {
        RawRequest r = RawRequest.parse(donor.latest().request);
        r.method = method;
        r.target = target;
        for (String h : List.of("Content-Length", "Content-Type", "Accept-Encoding", "If-None-Match", "If-Modified-Since", "Range", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "SOAPAction", "Upgrade",
                ApiRepository.TOOL_HEADER)) r.removeHeader(h);
        r.body = Text.nz(body);
        if (!r.body.isEmpty()) r.setHeader("Content-Type", Text.blank(type) ? r.body.trim().startsWith("{") ? "application/json" : "application/x-www-form-urlencoded" : type);
        r.setHeader("Accept", "application/json, text/plain, */*");
        return r;
    }

    private RawResponse send(Endpoint donor, RawRequest r) throws Exception {
        RawRequest x = r.copy();
        x.setHeader(ApiRepository.TOOL_HEADER, "code");
        return sender.send(ScanContext.target(donor), x.toRaw());
    }

    public Result probe(Endpoint donor, String method, String target, String type, String body) throws Exception {
        int[] sent = {0};
        RawRequest r = request(donor, method, target, type, body);
        RawResponse none = unknown.get(donor.origin + method);
        if (none == null) {
            // the control request carries no body, so a catch-all handler has nothing to act on
            none = send(donor, request(donor, method, "/ob-" + Text.randomToken(6), null, null));
            sent[0]++;
            unknown.put(donor.origin + method, none);
        }
        RawResponse resp = send(donor, r);
        sent[0]++;
        String verdict = resp.status == 404 || resp.status == 501 ? "missing"
                : resp.status == none.status && Similarity.score(Text.nz(resp.body), Text.nz(none.body)) > 0.97 ? "same-as-unknown" : "exists";
        String id = null;
        if (verdict.equals("exists")) {
            ObservedExchange ex = new ObservedExchange();
            ex.scheme = donor.scheme;
            ex.host = donor.host;
            ex.port = donor.port;
            ex.method = method;
            ex.target = target;
            ex.requestHeaders = new ArrayList<>(r.headers);
            ex.requestBody = r.body;
            ex.status = resp.status;
            ex.responseHeaders = new ArrayList<Header>(resp.headers);
            ex.responseBody = Text.nz(resp.body);
            ex.inScope = donor.inScope;
            id = repo.recordDiscovered(ex);
        }
        return new Result(verdict, id, r.toRaw(), resp, sent[0]);
    }

    /** Fetches scripts and source maps; returns how many answered with content. */
    public int fetch(List<String> urls, CodeBase code, int max, java.util.function.Predicate<String> allowed) {
        int ok = 0, n = 0;
        for (String url : urls) {
            if (n >= max || Thread.currentThread().isInterrupted()) break;
            String origin = url.replaceFirst("^(\\w+://[^/]+).*", "$1");
            Endpoint d = donor(origin);
            if (d == null || !allowed.test(url)) continue;
            n++;
            try {
                String target = url.substring(origin.length());
                RawResponse resp = send(d, request(d, "GET", target, null, null));
                if (resp.status != 200 || Text.nz(resp.header("Content-Type")).toLowerCase(Locale.ROOT).contains("html")) continue;
                ObservedExchange ex = ObservedExchange.of("GET", url, 200, null);
                ex.responseHeaders = new ArrayList<>(resp.headers);
                ex.responseBody = Text.nz(resp.body);
                ex.inScope = d.inScope;
                code.observe(ex);
                ok++;
            } catch (Exception ignored) {
                // unreachable: nothing to analyse
            }
        }
        return ok;
    }

    /** Fills {placeholders} with values that exist in traffic, so that a route can be requested. */
    public String fill(String origin, String path) {
        StringBuilder sb = new StringBuilder();
        for (String s : path.split("(?=/)")) {
            if (!s.contains("{")) {
                sb.append(s);
                continue;
            }
            String name = s.replaceAll("^/|[{}]", "").toLowerCase(Locale.ROOT), value = null;
            for (Endpoint e : repo.endpoints()) {
                if (!e.origin.equals(origin) || value != null) continue;
                for (var p : e.params.values()) {
                    if (p.location != com.omniburp.model.ParamLocation.HEADER && !p.examples.isEmpty() && (p.name.equalsIgnoreCase(name) || p.name.toLowerCase(Locale.ROOT).endsWith("/" + name))) {
                        value = p.examples.iterator().next();
                        break;
                    }
                }
            }
            sb.append(s, 0, s.indexOf('{')).append(value != null && value.matches("[\\w.@-]{1,80}") ? value : "1").append(s.substring(s.lastIndexOf('}') + 1));
        }
        return sb.toString();
    }
}
