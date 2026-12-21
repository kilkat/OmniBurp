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
import com.omniburp.util.Text;

import java.util.List;

/** SQL injection: error-based signatures and confirmed boolean-based differential probes. */
public class SqliCheck implements ScanCheck {
    @Override
    public String id() {
        return "sqli";
    }

    @Override
    public String name() {
        return "SQL injection";
    }

    @Override
    public String category() {
        return "Injection";
    }

    @Override
    public String description() {
        return "Error-based (40+ DBMS / ORM error signatures) and boolean-based (true/false pairs, confirmed twice) probes per parameter.";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.number("maxParams", "Max parameters per endpoint", 12, null),
                OptionSpec.bool("boolean", "Boolean-based probes", true, "Compares AND 1=1 / AND 1=2 style pairs against the baseline"),
                OptionSpec.bool("cookies", "Test cookies", false, null));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return Probes.hasParams(ep);
    }

    @Override
    public void run(ScanContext ctx) {
        int max = ctx.optInt("maxParams", 12, 1, 100);
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.latest().request);
            Exchange b1 = ctx.send(ep, base);
            Exchange b2 = ctx.send(ep, base);
            if (!b1.ok()) {
                ctx.log("baseline failed for " + ep.method + " " + ep.path + ": " + b1.error());
                continue;
            }
            double stability = Probes.similarity(b1, b2);
            for (InsertionPoint p : Probes.params(ep, ctx.optBool("cookies", false), max)) {
                if (ctx.cancelled()) return;
                if (!errorBased(ctx, ep, base, b1, p) && ctx.optBool("boolean", true)) booleanBased(ctx, ep, base, b1, stability, p);
            }
            ctx.progress();
        }
    }

    private boolean errorBased(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline, InsertionPoint p) {
        String orig = Text.nz(p.original);
        for (String suffix : new String[]{"'", "\"", "')", "\\"}) {
            String payload = orig + suffix;
            Exchange x = ctx.send(ep, Probes.inject(base, p, payload));
            if (!x.ok()) continue;
            String m = Probes.newMatch(Probes.SQL_ERRORS, x.body(), baseline.body());
            if (m != null) {
                ctx.finding(Finding.of("high", "SQL injection (error-based)").endpoint(ep).at(Probes.label(p), payload).confidence("firm")
                        .evidence(m)
                        .detail("Appending " + suffix + " to the value produced a database error that is absent from the normal response, "
                                + "so the value is concatenated into a SQL statement.")
                        .remediation("Use parameterised queries / prepared statements; never concatenate input into SQL. Hide database errors from clients.")
                        .exchange(x));
                return true;
            }
        }
        return false;
    }

    private void booleanBased(ScanContext ctx, Endpoint ep, RawRequest base, Exchange baseline, double stability, InsertionPoint p) {
        String o = Text.nz(p.original);
        String[][] pairs = Text.isInteger(o)
                ? new String[][]{{o + " AND 1=1", o + " AND 1=2"}, {o + "' AND '1'='1", o + "' AND '1'='2"}}
                : new String[][]{{o + "' AND '1'='1", o + "' AND '1'='2"}, {o + "' AND 1=1-- -", o + "' AND 1=2-- -"},
                {o + "\" AND \"1\"=\"1", o + "\" AND \"1\"=\"2"}, {o + "') AND ('1'='1", o + "') AND ('1'='2"}};
        double need = Math.min(0.97, Math.max(0.9, stability - 0.02));
        for (String[] pair : pairs) {
            Exchange t = ctx.send(ep, Probes.inject(base, p, pair[0]));
            if (!t.ok() || t.status() != baseline.status() || Probes.similarity(baseline, t) < need) continue;
            Exchange f = ctx.send(ep, Probes.inject(base, p, pair[1]));
            if (!f.ok() || !differs(baseline, f, need)) continue;
            // confirm once more to rule out flaky content
            Exchange t2 = ctx.send(ep, Probes.inject(base, p, pair[0]));
            Exchange f2 = ctx.send(ep, Probes.inject(base, p, pair[1]));
            if (t2.status() == baseline.status() && Probes.similarity(baseline, t2) >= need && differs(baseline, f2, need)) {
                ctx.finding(Finding.of("high", "SQL injection (boolean-based)").endpoint(ep).at(Probes.label(p), pair[0] + "  |  " + pair[1])
                        .confidence("firm")
                        .evidence("true condition ≈ original (similarity " + fmt(Probes.similarity(baseline, t)) + "), false condition differs (status "
                                + f.status() + ", similarity " + fmt(Probes.similarity(baseline, f)) + ")")
                        .detail("The response follows the truth value of injected SQL conditions, confirmed twice. The value is interpreted as SQL.")
                        .remediation("Use parameterised queries / prepared statements; never concatenate input into SQL.")
                        .exchange(f));
                return;
            }
        }
    }

    private static boolean differs(Exchange baseline, Exchange x, double need) {
        return x.ok() && (x.status() != baseline.status() || Probes.similarity(baseline, x) < need - 0.1);
    }

    private static String fmt(double d) {
        return String.format("%.2f", d);
    }
}
