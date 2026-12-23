package com.omniburp.scan.checks;

import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Text;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** CORS policies that let a foreign site read responses with the victim's session. */
public final class CorsCheck implements ScanCheck {
    @Override
    public String id() {
        return "cors";
    }

    @Override
    public String name() {
        return "CORS misconfiguration";
    }

    @Override
    public String category() {
        return "Access control";
    }

    @Override
    public String description() {
        return "Sends foreign, null and look-alike origins and reports those the server trusts, weighing whether credentials are allowed.";
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return !ep.webSocket() && !ep.kind.equals("static") && !ep.kind.equals("preflight");
    }

    @Override
    public void run(ScanContext ctx) {
        Set<String> reported = new HashSet<>();
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.latest().request);
            Map<String, String> origins = new LinkedHashMap<>();
            origins.put("https://ob-cors.example", "any origin");
            origins.put("null", "the null origin (sandboxed frames, local files)");
            origins.put(ep.scheme + "://" + ep.host + ".ob-cors.example", "origins that merely start with the site's name");
            origins.put(ep.scheme + "://ob-cors" + ep.host, "origins that merely end with the site's name");
            for (var o : origins.entrySet()) {
                RawRequest r = base.copy();
                r.setHeader("Origin", o.getKey());
                Exchange x = ctx.send(ep, r);
                if (!x.ok()) break;
                String allow = Text.nz(x.response().header("Access-Control-Allow-Origin")).trim();
                if (!allow.equalsIgnoreCase(o.getKey())) continue;
                boolean creds = "true".equalsIgnoreCase(Text.nz(x.response().header("Access-Control-Allow-Credentials")).trim());
                boolean cookies = ep.authTypes.stream().anyMatch(t -> t.toLowerCase().contains("cookie")) || base.header("Cookie") != null;
                // without credentials only data that is public anyway (or behind a network boundary) can be read
                String sev = creds && cookies && x.success() ? "high" : creds ? "medium" : "info";
                if (reported.add(ep.origin + sev + o.getValue())) {
                    ctx.finding(Finding.of(sev, "CORS trusts " + o.getValue()).endpoint(ep).at("header:Origin", o.getKey()).confidence("certain")
                            .evidence("Access-Control-Allow-Origin: " + allow + (creds ? "\nAccess-Control-Allow-Credentials: true" : ""))
                            .detail(creds ? "A page on such an origin can read this response with the visitor's cookies. Whether a browser sends the cookie cross-site also depends on its SameSite attribute."
                                    : "Responses can be read cross-origin, but only without the visitor's cookies.")
                            .remediation("Compare the Origin with an exact list of trusted origins and never reflect it.").exchange(x));
                }
                break;   // the first, most general origin says it all
            }
            ctx.progress();
        }
    }
}
