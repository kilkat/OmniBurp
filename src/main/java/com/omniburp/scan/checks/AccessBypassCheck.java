package com.omniburp.scan.checks;

import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.UnaryOperator;

/** Gets past 401 / 403 answers through differences between the access rule and the application. */
public final class AccessBypassCheck implements ScanCheck {
    private record Trick(String name, UnaryOperator<RawRequest> change) {}

    @Override
    public String id() {
        return "access-bypass";
    }

    @Override
    public String name() {
        return "401 / 403 bypass";
    }

    @Override
    public String category() {
        return "Access control";
    }

    @Override
    public String description() {
        return "For endpoints that answered 401 or 403: path spelling variants, rewrite headers and claimed internal addresses, each success confirmed twice against a control request.";
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return !ep.webSocket() && (ep.responses.containsKey("403") || ep.responses.containsKey("401")) && ep.samples.stream().anyMatch(s -> s.status == 403 || s.status == 401);
    }

    private static Trick path(String name, UnaryOperator<String> f) {
        return new Trick(name, r -> {
            RawRequest x = r.copy();
            x.setPathAndQuery(f.apply(r.path()), r.query());
            return x;
        });
    }

    private static Trick header(String h, String v) {
        return new Trick(h + ": " + v, r -> {
            RawRequest x = r.copy();
            x.setHeader(h, v);
            return x;
        });
    }

    private static List<Trick> tricks(String p) {
        int last = p.lastIndexOf('/');
        String head = p.substring(0, last + 1), tail = p.substring(last + 1);
        List<Trick> l = new ArrayList<>(List.of(path("trailing slash", x -> x + "/"), path("double slash", x -> "/" + x), path("/./", x -> "/." + x), path("/%2e/", x -> head + "%2e/" + tail),
                path("matrix parameter", x -> x + ";a=b"), path("..;/", x -> head + "..;" + head + tail), path("trailing %20", x -> x + "%20"), path("trailing %09", x -> x + "%09"), path("trailing ?", x -> x + "%3f"),
                path(".json", x -> x + ".json"), path("upper case", x -> head + tail.toUpperCase(Locale.ROOT))));
        if (!tail.isEmpty()) l.add(path("encoded letter", x -> head + String.format("%%%02x", (int) tail.charAt(0)) + tail.substring(1)));
        for (String h : List.of("X-Forwarded-For", "X-Real-IP", "X-Custom-IP-Authorization", "X-Originating-IP", "Client-IP", "X-Forwarded-Host")) l.add(header(h, h.endsWith("Host") ? "localhost" : "127.0.0.1"));
        for (String h : List.of("X-Original-URL", "X-Rewrite-URL")) {
            l.add(new Trick(h, r -> {
                RawRequest x = r.copy();
                x.setHeader(h, r.target);
                x.target = "/";
                return x;
            }));
        }
        return l;
    }

    @Override
    public void run(ScanContext ctx) {
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.samples.stream().filter(s -> s.status == 403 || s.status == 401).reduce((a, b) -> b).orElseThrow().request);
            Exchange denied = ctx.send(ep, base);
            if (denied.status() != 401 && denied.status() != 403) {
                ctx.log(ep.method + " " + ep.path + ": no longer denied (" + denied.status() + ")");
                ctx.progress();
                continue;
            }
            RawRequest rootReq = base.copy();
            rootReq.target = "/";
            Exchange root = ctx.send(ep, rootReq);
            RawRequest missReq = base.copy();
            missReq.target = "/ob-" + Text.randomToken(5);
            Exchange unknown = ctx.send(ep, missReq);
            for (Trick t : tricks(base.path())) {
                if (ctx.cancelled()) return;
                RawRequest r = t.change.apply(base);
                Exchange x = ctx.send(ep, r);
                // the start page or the catch-all page is not the protected resource
                if (!x.success() || Probes.similarity(x, root) > 0.95 || unknown.success() && Probes.similarity(x, unknown) > 0.95) continue;
                Exchange again = ctx.send(ep, r), control = ctx.send(ep, base);
                if (!again.success() || control.success()) continue;
                ctx.finding(Finding.of("high", "Access rule bypassed (" + t.name + ")").endpoint(ep).at("request", r.method + " " + r.target).confidence("firm")
                        .evidence("normal request: " + control.status() + ", modified request: " + again.status() + " with " + again.body().length() + " characters")
                        .detail("The resource is refused normally but served when the request is written differently, so the rule and the application disagree about what is requested. Confirmed twice.")
                        .remediation("Enforce authorization in the application itself, on the normalised path, and ignore rewrite and address headers from clients.").exchange(again));
                break;
            }
            ctx.progress();
        }
    }
}
