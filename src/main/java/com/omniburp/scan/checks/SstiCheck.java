package com.omniburp.scan.checks;

import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;

import java.util.List;

/**
 * Server-side template injection: injects arithmetic in the syntax of each template family between
 * random markers and looks for the evaluated product, then fingerprints the engine.
 */
public class SstiCheck implements ScanCheck {
    /** Expression syntaxes: label, template with {E} for the expression. */
    private static final String[][] SYNTAX = {
            {"{{ }} — Jinja2 / Twig / Nunjucks / Tornado", "{{{E}}}"},
            {"${ } — FreeMarker / JSP EL / Mako / Groovy / JS template", "${{E}}"},
            {"<%= %> — ERB / EJS", "<%= {E} %>"},
            {"#{ } — Ruby / Pug / JSF EL", "#{{E}}"},
            {"*{ } — Thymeleaf", "*{{E}}"},
            {"[[${ }]] — Thymeleaf inline", "[[${{E}}]]"},
            {"@( ) — Razor", "@({E})"},
            {"{ } — Smarty", "{{E}}"},
            {"#set — Velocity", "#set($ob={E})${ob}"},
            {"{{= }} — doT", "{{={E}}}"},
    };

    @Override
    public String id() {
        return "ssti";
    }

    @Override
    public String name() {
        return "Template injection (SSTI)";
    }

    @Override
    public String category() {
        return "Injection";
    }

    @Override
    public String description() {
        return "Evaluates arithmetic in 10 template syntaxes per parameter and fingerprints the engine (Jinja2 vs Twig, …). Low noise, no OAST needed.";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.number("maxParams", "Max parameters per endpoint", 12, null),
                OptionSpec.bool("errorProbe", "Report template-engine errors", true, "Sends a syntax-breaking polyglot and reports template error messages"),
                OptionSpec.bool("cookies", "Test cookies", false, null));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return Probes.hasParams(ep);
    }

    @Override
    public void run(ScanContext ctx) {
        int max = ctx.optInt("maxParams", 12, 1, 100);
        boolean errors = ctx.optBool("errorProbe", true);
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.latest().request);
            Exchange baseline = ctx.send(ep, base);
            for (InsertionPoint p : Probes.params(ep, ctx.optBool("cookies", false), max)) {
                if (ctx.cancelled()) return;
                testPoint(ctx, ep, base, baseline, p, errors);
            }
            ctx.progress();
        }
    }

    private void testPoint(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline, InsertionPoint p, boolean errors) {
        String a = Probes.rand(4);
        String b = Probes.rand(4);
        String product = Long.toString(Long.parseLong(a) * Long.parseLong(b));
        String pre = "zq" + Probes.letters(3);
        String post = Probes.letters(3) + "qz";
        String orig = p.original == null ? "" : p.original;
        for (String[] s : SYNTAX) {
            String expr = s[1].replace("{E}", a + "*" + b);
            String payload = orig + pre + expr + post;
            Exchange x = ctx.send(ep, Probes.inject(base, p, payload));
            if (!x.ok()) continue;
            if (x.body().contains(pre + product + post) && !baseline.body().contains(product)) {
                String engine = fingerprint(ctx, ep, base, p, orig, s);
                ctx.finding(Finding.of("high", "Server-side template injection" + (engine != null ? " (" + engine + ")" : ""))
                        .endpoint(ep).at(Probes.label(p), payload).confidence("firm")
                        .evidence(pre + product + post + " (" + a + "*" + b + " evaluated)")
                        .detail("The expression " + expr + " was evaluated by the server: the response contains " + product + ". Syntax family: "
                                + s[0] + (engine != null ? ". Engine fingerprint: " + engine + "." : ".") + " SSTI usually leads to remote code execution.")
                        .remediation("Never build templates from user input. Pass data as template variables, or render user templates in a sandboxed engine.")
                        .exchange(x));
                return;
            }
        }
        if (errors) {
            String payload = orig + "${{<%[%'\"}}%\\.";
            Exchange x = ctx.send(ep, Probes.inject(base, p, payload));
            String m = x.ok() ? Probes.newMatch(Probes.TEMPLATE_ERRORS, x.body(), baseline.body()) : null;
            if (m != null) {
                ctx.finding(Finding.of("medium", "Template engine error triggered by input").endpoint(ep).at(Probes.label(p), payload)
                        .confidence("tentative").evidence(m)
                        .detail("A template-syntax polyglot produced a template engine error, so the parameter probably reaches a template. "
                                + "Confirm with the arithmetic probes or SSTImap.")
                        .remediation("Do not concatenate user input into templates.")
                        .exchange(x));
            }
        }
    }

    /** Distinguishes engines within a syntax family. */
    private String fingerprint(ScanContext ctx, Endpoint ep, RawRequest base, InsertionPoint p, String orig, String[] syntax) {
        String pre = "zq" + Probes.letters(3);
        String post = Probes.letters(3) + "qz";
        String n = Probes.rand(3);
        if (syntax[1].startsWith("{{{")) {
            // Python repeats the string ('123'*3 = 123123123); PHP / JS coerce it to a number (369)
            Exchange x = ctx.send(ep, Probes.inject(base, p, orig + pre + "{{'" + n + "'*3}}" + post));
            String body = x.body();
            if (body.contains(pre + n + n + n + post)) {
                // Jinja2 has filters; in Tornado `|` is Python's bitwise or and `upper` is an undefined name
                Exchange f = ctx.send(ep, Probes.inject(base, p, orig + pre + "{{'ob'|upper}}" + post));
                return f.body().contains(pre + "OB" + post) ? "Jinja2 (Python)" : "Tornado / Python expression template";
            }
            if (body.contains(pre + (Long.parseLong(n) * 3) + post)) return "Twig (PHP) or Nunjucks (Node.js)";
            return null;
        }
        if (syntax[1].startsWith("${")) {
            Exchange x = ctx.send(ep, Probes.inject(base, p, orig + pre + "${\"z\".join(\"ab\")}" + post));
            if (x.body().contains(pre + "azb" + post)) return "Mako (Python)";
            x = ctx.send(ep, Probes.inject(base, p, orig + pre + "${\"ob\"?upper_case}" + post));
            if (x.body().contains(pre + "OB" + post)) return "FreeMarker (Java)";
            return null;
        }
        if (syntax[1].startsWith("<%=")) {
            Exchange x = ctx.send(ep, Probes.inject(base, p, orig + pre + "<%= 'ab'.upcase %>" + post));
            if (x.body().contains(pre + "AB" + post)) return "ERB (Ruby)";
            return "EJS (Node.js)?";
        }
        return null;
    }
}
