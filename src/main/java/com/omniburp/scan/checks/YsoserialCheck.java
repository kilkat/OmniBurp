package com.omniburp.scan.checks;

import com.omniburp.decode.SerializedFormats;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.tools.Procs;
import com.omniburp.tools.Toolchain;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Confirms exploitable Java deserialization by generating a gadget payload with frohoff/ysoserial and replaying it at an
 * insertion point that already carries a Java serialized object.
 *
 * <p>The default gadget is <b>URLDNS</b>, which only performs a URL/DNS lookup when deserialized — it runs no code — so the
 * check confirms that attacker-controlled objects are deserialized without taking any action on the target. A finding means
 * the endpoint is a sink; whether a given gadget reaches code execution depends on the server's classpath. Use only against
 * systems you are authorised to test.
 */
public class YsoserialCheck implements ScanCheck {
    private final Toolchain toolchain;

    public YsoserialCheck(Toolchain toolchain) {
        this.toolchain = toolchain;
    }

    @Override
    public String id() {
        return "ysoserial";
    }

    @Override
    public String name() {
        return "ysoserial (Java gadget)";
    }

    @Override
    public String category() {
        return "Deserialization";
    }

    @Override
    public String engine() {
        return "ysoserial";
    }

    @Override
    public String description() {
        return "Generates a Java deserialization gadget with frohoff/ysoserial and replays it where a Java serialized object was "
                + "observed. Defaults to the URLDNS gadget, which performs only a lookup (no code execution), to confirm the sink.";
    }

    @Override
    public String unavailable() {
        if (toolchain.ysoserial().isEmpty()) return "ysoserial-all.jar is not installed — Settings → Tools → Install";
        if (toolchain.java().isEmpty()) return "Java launcher not found — set the Java path in Settings";
        return null;
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.text("gadget", "Gadget chain", "URLDNS", "ysoserial payload name; URLDNS only performs a lookup"),
                OptionSpec.text("argument", "Gadget argument", "http://127.0.0.1/ob-ysoserial",
                        "For URLDNS, a loopback URL (no DNS, no code execution)"),
                OptionSpec.bool("onlyUrldns", "Restrict to the non-executing URLDNS gadget", true,
                        "Safety guard: refuse code-execution gadgets unless unticked"));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return javaPoints(ep).size() > 0;
    }

    private static List<DeserializationCheck.Point> javaPoints(Endpoint ep) {
        List<DeserializationCheck.Point> out = new ArrayList<>();
        for (DeserializationCheck.Point p : DeserializationCheck.serializedPoints(ep)) {
            if ("Java".equals(p.detection().language())) out.add(p);
        }
        return out;
    }

    @Override
    public void run(ScanContext ctx) throws Exception {
        Path jar = toolchain.ysoserial().orElseThrow();
        Path java = toolchain.java().orElseThrow();
        String gadget = ctx.optText("gadget", "URLDNS").trim();
        String arg = ctx.optText("argument", "http://127.0.0.1/ob-ysoserial").trim();
        boolean onlyUrldns = ctx.optBool("onlyUrldns", true);
        if (!gadget.matches("[A-Za-z0-9_]{1,40}")) throw new IllegalArgumentException("Invalid gadget name");
        if (onlyUrldns && !gadget.equalsIgnoreCase("URLDNS")) {
            throw new IllegalArgumentException("Only URLDNS is allowed while the safety guard is on; untick it to use "
                    + "code-execution gadgets against a system you are authorised to test");
        }
        if (arg.isEmpty()) throw new IllegalArgumentException("The gadget needs an argument");

        byte[] payload = generate(ctx, java, jar, gadget, arg);
        if (payload == null) return;
        ctx.log("Generated " + gadget + " payload: " + payload.length + " bytes");

        for (Endpoint e : ctx.targets()) {
            if (ctx.cancelled()) return;
            List<DeserializationCheck.Point> points = javaPoints(e);
            if (points.isEmpty()) continue;
            RawRequest base = RawRequest.parse(e.latest().request);
            Exchange baseline = ctx.send(e, base);
            for (DeserializationCheck.Point sp : points) {
                if (ctx.cancelled()) return;
                String encoded = SerializedFormats.reencode(payload, sp.detection(), sp.point().original);
                RawRequest req = Probes.inject(base, sp.point(), encoded);
                Exchange x = ctx.send(e, req);
                if (!x.ok()) continue;
                // A deserialization error (filter rejection, stream error) while processing the gadget proves the server
                // deserializes the attacker-supplied object graph, so match it absolutely rather than against the baseline.
                String err = Probes.newMatch(Probes.DESER_ERRORS, x.body(), null);
                boolean changed = baseline.ok() && x.status() != baseline.status() && x.status() >= 500;
                if (err == null && !changed) continue;
                boolean confirmed = err != null;
                ctx.finding(Finding.of(confirmed ? "high" : "medium",
                                confirmed ? "Java deserialization sink confirmed with ysoserial gadget"
                                        : "Java serialized endpoint reacts to a ysoserial gadget")
                        .endpoint(e).at(Probes.label(sp.point()), gadget + " (" + payload.length + " bytes, " + sp.detection().encoding() + ")")
                        .confidence(confirmed ? "firm" : "tentative")
                        .evidence(err != null ? err : "baseline " + baseline.status() + " → gadget " + x.status())
                        .detail("A " + gadget + " gadget generated by ysoserial was sent in place of the observed serialized object. "
                                + (confirmed
                                ? "The server raised a deserialization error while processing it, confirming it deserializes attacker-controlled objects. "
                                : "The response changed, suggesting the value is deserialized. ")
                                + "URLDNS performs only a lookup; a gadget matching the server's classpath may reach code execution.")
                        .remediation("Do not deserialize client-controlled data. If unavoidable, apply an allow-list (ObjectInputFilter), "
                                + "sign and verify the blob, or migrate to a data-only format (JSON) with explicit DTOs.")
                        .extra("gadget", gadget)
                        .exchange(x));
                return; // one confirmation per endpoint is enough
            }
            ctx.progress();
        }
    }

    /** ysoserial targets Java 8; on 9+ these opens are required for its reflection (per the ysoserial README). */
    private static final List<String> ADD_OPENS = List.of(
            "--add-opens=java.base/java.net=ALL-UNNAMED",
            "--add-opens=java.base/java.util=ALL-UNNAMED",
            "--add-opens=java.base/java.lang=ALL-UNNAMED",
            "--add-opens=java.base/java.lang.reflect=ALL-UNNAMED",
            "--add-opens=java.base/java.io=ALL-UNNAMED",
            "--add-opens=java.base/sun.reflect.annotation=ALL-UNNAMED",
            "--add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.trax=ALL-UNNAMED");

    private byte[] generate(ScanContext ctx, Path java, Path jar, String gadget, String arg) {
        List<String> cmd = new ArrayList<>();
        cmd.add(java.toString());
        cmd.addAll(ADD_OPENS);
        cmd.addAll(List.of("-jar", jar.toString(), gadget, arg));
        ctx.command(Procs.display(cmd));
        Procs.Capture c = Procs.capture(cmd, jar.getParent(), 120);
        if (c.timedOut()) {
            ctx.warn("ysoserial timed out");
            return null;
        }
        if (c.stdout().length < 8) {
            ctx.warn("ysoserial produced no payload (gadget '" + gadget + "'): "
                    + c.stderr().lines().filter(l -> !l.isBlank()).reduce((a, b) -> b).orElse("exit " + c.exit()));
            return null;
        }
        return c.stdout();
    }
}
