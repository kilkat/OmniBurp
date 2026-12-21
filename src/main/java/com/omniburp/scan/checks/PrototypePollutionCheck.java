package com.omniburp.scan.checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Json;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Server-side prototype pollution (Node.js): pollutes Object.prototype through __proto__ /
 * constructor.prototype in JSON bodies and query strings, then detects it without relying on
 * reflection of the payload itself — via Express's "json spaces" setting (response indentation)
 * and via an inherited property appearing in a later, clean response.
 */
public class PrototypePollutionCheck implements ScanCheck {
    private static final int SPACES = 7;
    private static final Pattern INDENT = Pattern.compile("\\n {" + SPACES + "}\"");

    @Override
    public String id() {
        return "proto-pollution";
    }

    @Override
    public String name() {
        return "Prototype pollution (server-side)";
    }

    @Override
    public String category() {
        return "Injection";
    }

    @Override
    public String description() {
        return "Node.js: __proto__ / constructor.prototype in JSON bodies and query strings, detected via json-spaces indentation and inherited "
                + "properties in clean follow-up responses. Pollution persists in the target process until restart.";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.bool("jsonSpaces", "json spaces technique", true, "Changes Express's JSON indentation (reset to 0 afterwards)"),
                OptionSpec.bool("reflection", "Inherited-property technique", true, "Adds a random property that cannot be removed again"),
                OptionSpec.bool("query", "Query-string payloads", true, "?__proto__[x]=y for qs-style parsers"));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return Probes.jsonBody(ep) || (ep.latest() != null && RawRequest.parse(ep.latest().request).query() != null);
    }

    @Override
    public void run(ScanContext ctx) {
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.latest().request);
            Exchange baseline = ctx.send(ep, base);
            if (!baseline.ok()) continue;
            boolean found = false;
            if (Probes.jsonBody(ep)) found = jsonBody(ctx, ep, base, baseline);
            if (!found && ctx.optBool("query", true) && base.query() != null) query(ctx, ep, base, baseline);
            ctx.progress();
        }
    }

    private boolean jsonBody(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline) {
        ObjectNode body = (ObjectNode) Json.tryTree(base.body);
        for (String vector : new String[]{"__proto__", "constructor.prototype"}) {
            if (ctx.optBool("jsonSpaces", true) && !INDENT.matcher(baseline.body()).find()) {
                ObjectNode polluted = wrap(body, vector, Json.obj().put("json spaces", SPACES));
                Exchange inj = ctx.send(ep, withBody(base, polluted));
                Exchange after = ctx.send(ep, base);
                if (INDENT.matcher(after.body()).find() || INDENT.matcher(inj.body()).find()) {
                    ctx.send(ep, withBody(base, wrap(body, vector, Json.obj().put("json spaces", 0))));
                    ctx.finding(Finding.of("high", "Server-side prototype pollution (" + vector + ")").endpoint(ep)
                            .at("body:" + vector, Json.write(polluted)).confidence("firm")
                            .evidence("JSON responses switched to " + SPACES + "-space indentation after polluting \"json spaces\"")
                            .detail("Merging the request body into an object let " + vector + " write to Object.prototype. Express reads its "
                                    + "\"json spaces\" setting from a plain object, so the polluted value changed every JSON response. Server-side "
                                    + "prototype pollution often escalates to privilege escalation or RCE (e.g. via child_process options). "
                                    + "OmniBurp reset json spaces to 0 afterwards.")
                            .remediation("Use safe merge functions that skip __proto__, constructor and prototype keys, create objects with "
                                    + "Object.create(null), or freeze Object.prototype.")
                            .exchange(after));
                    return true;
                }
            }
            if (ctx.optBool("reflection", true)) {
                String key = "obpp" + Probes.letters(6);
                String val = Probes.rand(6);
                ObjectNode polluted = wrap(body, vector, Json.obj().put(key, val));
                ctx.send(ep, withBody(base, polluted));
                Exchange after = ctx.send(ep, base);
                if (after.body().contains(key) && !baseline.body().contains(key)) {
                    ctx.finding(Finding.of("high", "Server-side prototype pollution (" + vector + ", inherited property)").endpoint(ep)
                            .at("body:" + vector, Json.write(polluted)).confidence("firm")
                            .evidence("A clean follow-up response contains the injected property " + key)
                            .detail("The property was written to Object.prototype and is now inherited by every object, so it shows up in a "
                                    + "response to an unmodified request. The property persists until the server restarts.")
                            .remediation("Use safe merge functions that skip __proto__, constructor and prototype keys, or Object.create(null).")
                            .exchange(after));
                    return true;
                }
            }
        }
        return false;
    }

    private void query(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline) {
        String key = "obpp" + Probes.letters(6);
        for (String vector : new String[]{"__proto__[" + key + "]", "constructor[prototype][" + key + "]"}) {
            RawRequest r = base.copy();
            r.setPathAndQuery(base.path(), base.query() + "&" + vector.replace("[", "%5B").replace("]", "%5D") + "=1");
            ctx.send(ep, r);
            Exchange after = ctx.send(ep, base);
            if (after.body().contains(key) && !baseline.body().contains(key)) {
                ctx.finding(Finding.of("high", "Prototype pollution via query string").endpoint(ep).at("query:" + vector, vector + "=1")
                        .confidence("firm").evidence("A clean follow-up response contains " + key)
                        .detail("The query-string parser accepted bracket notation into Object.prototype.")
                        .remediation("Configure the query parser to reject prototype keys (e.g. qs allowPrototypes: false) and use safe merges.")
                        .exchange(after));
                return;
            }
        }
    }

    private static ObjectNode wrap(ObjectNode body, String vector, ObjectNode payload) {
        ObjectNode b = body.deepCopy();
        if (vector.equals("__proto__")) {
            b.set("__proto__", payload);
        } else {
            b.set("constructor", Json.obj().set("prototype", payload));
        }
        return b;
    }

    private static RawRequest withBody(RawRequest base, JsonNode body) {
        RawRequest r = base.copy();
        r.body = Json.write(body);
        r.removeHeader("Content-Length");
        return r;
    }
}
