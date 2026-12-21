package com.omniburp.scan.checks;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.decode.SerializedFormats;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Json;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;

/**
 * Insecure deserialization: finds serialized objects (Java, .NET, PHP, pickle, Ruby Marshal, …) in
 * parameters, cookies, headers and bodies; sends format-preserving corrupted objects to provoke
 * deserializer errors; and probes JSON bodies for polymorphic type handling (@class / @type / $type).
 */
public class DeserializationCheck implements ScanCheck {
    @Override
    public String id() {
        return "deserialization";
    }

    @Override
    public String name() {
        return "Insecure deserialization";
    }

    @Override
    public String category() {
        return "Deserialization";
    }

    @Override
    public String description() {
        return "Detects Java / .NET / PHP / pickle / Ruby / node-serialize objects in requests, confirms server-side deserialization with "
                + "corrupted objects, and tests JSON polymorphic typing (Jackson @class, fastjson @type, Json.NET $type).";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.bool("active", "Send corrupted objects", true, "Confirms deserialization through error messages"),
                OptionSpec.bool("jsonTypes", "JSON polymorphic type probes", true, null));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        if (ep.latest() == null) return false;
        return ep.flags.contains("serialized") || Probes.jsonBody(ep) || !serializedPoints(ep).isEmpty();
    }

    record Point(InsertionPoint point, SerializedFormats.Detection detection) {}

    static List<Point> serializedPoints(Endpoint ep) {
        List<Point> out = new ArrayList<>();
        for (InsertionPoint p : InsertionPoints.compute(ep)) {
            SerializedFormats.Detection d = SerializedFormats.detect(p.original);
            if (d != null) out.add(new Point(p, d));
        }
        RawRequest r = RawRequest.parse(ep.latest().request);
        if (out.isEmpty() && r.body != null && !r.body.isEmpty() && Json.tryTree(r.body) == null) {
            SerializedFormats.Detection d = SerializedFormats.detect(r.body);
            if (d != null) {
                InsertionPoint whole = new InsertionPoint(ParamLocation.BODY, "(raw body)", r.body);
                out.add(new Point(whole, d));
            }
        }
        return out;
    }

    @Override
    public void run(ScanContext ctx) {
        // The same serialized cookie is usually sent to every endpoint: report it once per origin + parameter, and not at all
        // where another endpoint already confirmed that it is deserialized.
        java.util.Set<String> confirmed = new java.util.HashSet<>();
        Map<String, Finding> passive = new LinkedHashMap<>();
        Map<String, Integer> seenOn = new LinkedHashMap<>();
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.latest().request);
            Exchange baseline = null;
            for (Point sp : serializedPoints(ep)) {
                String key = ep.origin + " " + Probes.label(sp.point());
                if (baseline == null) baseline = ctx.send(ep, base);
                boolean hit = ctx.optBool("active", true) && active(ctx, ep, base, baseline, sp);
                if (hit) {
                    confirmed.add(key);
                    continue;
                }
                seenOn.merge(key, 1, Integer::sum);
                passive.putIfAbsent(key, Finding.of("medium", sp.detection().format() + " in request").endpoint(ep)
                        .at(Probes.label(sp.point()), null).confidence("firm")
                        .evidence(sp.detection().encoding() + " · " + sp.detection().preview())
                        .detail("The client sends a serialized " + sp.detection().language() + " object. If the server deserializes it without "
                                + "an allow-list, gadget chains (ysoserial, ysoserial.net, PHPGGC, pickle __reduce__) can lead to remote code "
                                + "execution. The corrupted-object probe did not produce a recognisable error; verify manually.")
                        .remediation("Do not deserialize client-controlled data; use JSON with explicit DTOs, or sign and verify the blob "
                                + "and apply a class allow-list (e.g. ObjectInputFilter).")
                        .exchange(baseline));
            }
            if (ctx.optBool("jsonTypes", true) && Probes.jsonBody(ep)) {
                if (baseline == null) baseline = ctx.send(ep, base);
                jsonTypes(ctx, ep, base, baseline);
            }
            ctx.progress();
        }
        passive.forEach((key, f) -> {
            if (confirmed.contains(key)) return;
            int n = seenOn.getOrDefault(key, 1);
            if (n > 1) f.extra("seenOnEndpoints", Integer.toString(n));
            ctx.finding(f);
        });
    }

    private boolean active(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline, Point sp) {
        String bad = SerializedFormats.corrupt(sp.point().original, sp.detection());
        RawRequest req;
        if (sp.point().name.equals("(raw body)")) {
            req = base.copy();
            req.body = bad;
        } else {
            req = Probes.inject(base, sp.point(), bad);
        }
        Exchange x = ctx.send(ep, req);
        if (!x.ok()) return false;
        String m = Probes.newMatch(Probes.DESER_ERRORS, x.body(), baseline == null ? "" : baseline.body());
        if (m == null) return false;
        ctx.finding(Finding.of("high", "Server deserializes client-supplied " + sp.detection().language() + " objects").endpoint(ep)
                .at(Probes.label(sp.point()), bad).confidence("firm")
                .evidence(m)
                .detail("A corrupted " + sp.detection().format() + " (" + sp.detection().encoding() + ") made the server raise a deserialization "
                        + "error, so the value is deserialized server-side. With a suitable gadget chain on the classpath this is remote code execution.")
                .remediation("Stop deserializing client-controlled data. If unavoidable, sign the payload (HMAC) and verify before "
                        + "deserializing, and restrict classes with an allow-list (ObjectInputFilter / SerializationBinder / allowed_classes).")
                .extra("format", sp.detection().format())
                .exchange(x));
        return true;
    }

    private void jsonTypes(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline) {
        ObjectNode body = (ObjectNode) Json.tryTree(base.body);
        String cls = "ob.Probe" + Probes.letters(5);
        String[][] probes = {
                {"@class", cls, "Jackson default typing"},
                {"@type", cls, "fastjson / Jackson @type"},
                {"$type", cls + ", OmniBurpProbe", "Json.NET TypeNameHandling"},
                {"@c", "." + cls, "Jackson minimal class"},
        };
        for (String[] p : probes) {
            ObjectNode b = body.deepCopy();
            b.put(p[0], p[1]);
            RawRequest r = base.copy();
            r.body = Json.write(b);
            Exchange x = ctx.send(ep, r);
            if (!x.ok()) continue;
            String marker = p[1].contains(",") ? p[1].substring(0, p[1].indexOf(',')) : p[1].replaceFirst("^\\.", "");
            String m = Probes.newMatch(Probes.DESER_ERRORS, x.body(), baseline.body());
            if (m != null && x.body().contains(marker)) {
                ctx.finding(Finding.of("high", "Polymorphic JSON deserialization (" + p[2] + ")").endpoint(ep).at("body:" + p[0], p[0] + ": " + p[1])
                        .confidence("firm").evidence(m)
                        .detail("The JSON parser tried to resolve the class named in \"" + p[0] + "\", so attacker-chosen types are "
                                + "instantiated. Known gadget types (JNDI / template classes) can lead to remote code execution.")
                        .remediation("Disable default / polymorphic typing (Jackson activateDefaultTyping, fastjson autoType, Json.NET "
                                + "TypeNameHandling) or restrict it to an allow-list of DTO types.")
                        .exchange(x));
                return;
            }
        }
    }
}
