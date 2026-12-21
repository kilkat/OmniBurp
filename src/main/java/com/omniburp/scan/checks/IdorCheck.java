package com.omniburp.scan.checks;

import com.omniburp.idor.IdorEngine;
import com.omniburp.idor.IdorSession;
import com.omniburp.model.Endpoint;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;

import java.util.ArrayList;
import java.util.List;

/** Broken access control: session swap (horizontal / vertical) and resource-id swap via the IDOR engine. */
public class IdorCheck implements ScanCheck {
    private final IdorEngine idor;

    public IdorCheck(IdorEngine idor) {
        this.idor = idor;
    }

    @Override
    public String id() {
        return "idor";
    }

    @Override
    public String name() {
        return "IDOR / access control";
    }

    @Override
    public String category() {
        return "Access control";
    }

    @Override
    public String description() {
        return "Replays each request as every saved session (and anonymously) and with other users' ids; flags same-as-owner responses "
                + "(horizontal IDOR) and lower-privilege successes (vertical escalation). Manage sessions from the Scanner.";
    }

    @Override
    public List<OptionSpec> options() {
        List<OptionSpec.Choice> owners = new ArrayList<>();
        owners.add(new OptionSpec.Choice(IdorEngine.ORIGINAL, "Captured request (as recorded)"));
        for (IdorSession s : idor.sessions()) if (!s.anonymous) owners.add(new OptionSpec.Choice(s.id, s.name));
        return List.of(
                OptionSpec.select("owner", "Baseline (owner)", IdorEngine.ORIGINAL, owners, null),
                OptionSpec.select("ownerPrivilege", "Owner privilege", "1",
                        OptionSpec.choices("0", "guest (0)", "1", "user (1)", "2", "admin (2)", "3", "super admin (3)"),
                        "Used when the baseline is the captured request"),
                OptionSpec.bool("swapIds", "Swap resource ids", true, "Replays with ids observed in other sessions / neighbouring ids"),
                OptionSpec.number("threshold", "Similarity threshold", 0.85, "0.5 – 1.0"));
    }

    @Override
    public void run(ScanContext ctx) {
        IdorEngine.ScanRequest req = new IdorEngine.ScanRequest();
        req.ownerSessionId = ctx.optText("owner", IdorEngine.ORIGINAL);
        req.ownerPrivilege = ctx.optInt("ownerPrivilege", 1, 0, 9);
        req.swapIds = ctx.optBool("swapIds", true);
        req.threshold = Math.max(0.5, Math.min(1.0, ctx.optDouble("threshold", 0.85)));
        ctx.note(idor.sessions().size() + " session(s) incl. anonymous");
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            idor.scanEndpoint(ep, req, row -> {
                ctx.countRequests(1);
                report(ctx, ep, row);
            }, ctx::cancelled);
            ctx.progress();
        }
    }

    private void report(ScanContext ctx, Endpoint ep, IdorEngine.Row r) {
        String line = r.kind + " · " + r.sessionName + (r.swapped != null ? " · " + r.swapped : "") + " → " + r.status + " " + r.verdict;
        ctx.log(ep.method + " " + ep.path + ": " + line);
        boolean interesting = "ESCALATION".equals(r.verdict)
                || ("SAME_AS_OWNER".equals(r.verdict) && !"info".equals(r.severity))
                || ("DIFFERENT".equals(r.verdict) && ("medium".equals(r.severity) || "low".equals(r.severity)));
        if (!interesting) return;
        String title = switch (r.verdict) {
            case "ESCALATION" -> "Privilege escalation: " + r.sessionName + " gets the owner's response";
            case "SAME_AS_OWNER" -> r.kind.equals("id-swap") ? "IDOR: another user's resource returned" : "IDOR: " + r.sessionName + " gets the owner's response";
            default -> r.kind.equals("id-swap") ? "Swapped resource id accepted" : r.sessionName + " succeeded with a different response";
        };
        String confidence = "DIFFERENT".equals(r.verdict) ? "tentative" : "firm";
        Finding f = Finding.of(r.severity, title).endpoint(ep).confidence(confidence)
                .at(r.kind.equals("id-swap") ? r.swapped : "session:" + r.sessionName, r.swapped)
                .evidence("owner " + r.ownerStatus + " · test " + r.status + " · similarity " + String.format("%.2f", r.similarity))
                .detail(r.note)
                .remediation("Enforce object-level authorization on the server for every request (check that the caller owns or may access the "
                        + "resource), and role checks for privileged operations.");
        f.request = r.request;
        f.response = r.response;
        f.extra("verdict", r.verdict).extra("session", r.sessionName).extra("kind", r.kind);
        ctx.finding(f);
    }
}
