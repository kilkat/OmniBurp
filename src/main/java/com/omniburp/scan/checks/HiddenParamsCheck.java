package com.omniburp.scan.checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.code.CodeBase;
import com.omniburp.collect.ApiRepository;
import com.omniburp.idor.Similarity;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.BodyFormat;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Finds parameters the application understands but never shows, from a word list, sibling endpoints and the target's own code. */
public final class HiddenParamsCheck implements ScanCheck {
    private static final int CHUNK = 24;
    private static final List<String> COMMON = List.of(("debug test admin isAdmin is_admin role roles user userId user_id uid id account account_id email username name group groupId org orgId tenant tenant_id "
            + "redirect redirect_uri redirect_url return returnUrl return_url next url uri continue dest destination callback jsonp cb format type output template view page lang locale theme layout "
            + "file filename path dir folder include doc document download src source action cmd exec command query q search filter filters sort order orderBy sort_by limit offset count size page_size per_page "
            + "fields select expand embed include_deleted deleted hidden internal private preview draft verbose trace log level mode env config settings feature features flag flags version v api_version key apikey api_key "
            + "token access_token auth session sid csrf code state scope permissions privileges status enabled active verified approved confirmed price amount total discount coupon currency quantity balance credit "
            + "force override bypass skip skip_auth no_cache cache refresh raw full all from to start end date since until host domain ip port proxy target webhook ref referrer method _method").split(" "));
    private static final Set<String> TELLING = Set.of("debug", "test", "admin", "isadmin", "is_admin", "role", "roles", "url", "uri", "file", "path", "template", "redirect", "callback", "cmd", "exec", "internal", "trace", "permissions",
            "privileges", "skip_auth", "bypass", "override", "price", "amount", "discount", "balance", "user_id", "userid", "tenant", "tenant_id", "include_deleted", "verified", "approved");

    private final ApiRepository repo;
    private final CodeBase code;

    public HiddenParamsCheck(ApiRepository repo, CodeBase code) {
        this.repo = repo;
        this.code = code;
    }

    @Override
    public String id() {
        return "hidden-params";
    }

    @Override
    public String name() {
        return "Hidden parameters";
    }

    @Override
    public String category() {
        return "Discovery";
    }

    @Override
    public String description() {
        return "Tries parameter names from a word list, from sibling endpoints and from the target's own scripts, many per request, and narrows down those that change the response.";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(OptionSpec.number("max", "Max names per endpoint", 220, null));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return !ep.webSocket() && !ep.kind.equals("static") && !ep.kind.equals("preflight") && !ep.kind.equals("graphql") && !ep.kind.equals("soap");
    }

    private List<String> names(Endpoint ep, int max) {
        Set<String> have = new LinkedHashSet<>(), out = new LinkedHashSet<>();
        ep.params.values().forEach(p -> have.add(leaf(p.name)));
        out.addAll(code.parameterNames(ep.origin, 100));
        for (Endpoint e : repo.endpoints()) {
            if (!e.origin.equals(ep.origin)) continue;
            e.params.values().stream().filter(p -> p.location == ParamLocation.QUERY || p.location == ParamLocation.BODY).map(p -> leaf(p.name)).filter(n -> n.matches("[A-Za-z][\\w.-]{1,40}")).limit(60).forEach(out::add);
        }
        out.addAll(COMMON);
        out.removeIf(n -> have.contains(n));
        return out.stream().limit(max).toList();
    }

    private static String leaf(String n) {
        return n.substring(n.lastIndexOf('/') + 1);
    }

    /** Adds parameters where the endpoint takes its input; null when the body has a shape nothing can be added to. */
    static RawRequest with(RawRequest base, Map<String, String> add) {
        RawRequest r = base.copy();
        StringBuilder pairs = new StringBuilder();
        add.forEach((k, v) -> pairs.append(pairs.length() == 0 ? "" : "&").append(k).append('=').append(v));
        JsonNode json = Text.blank(r.body) ? null : Json.tryTree(r.body);
        if (json instanceof ObjectNode o) {
            add.forEach(o::put);
            r.body = Json.write(o);
        } else if (!Text.blank(r.body) && BodyFormat.of(r) == BodyFormat.Type.FORM) {
            r.body = r.body.trim() + "&" + pairs;
        } else {
            r.setPathAndQuery(r.path(), (Text.blank(r.query()) ? "" : r.query() + "&") + pairs);
        }
        return r;
    }

    private record Baseline(int status, String location, String body, double noise) {}

    private static String clean(String body, String marker) {
        return Text.nz(body).replace(marker, "");
    }

    /** Whether the answer differs from what an unknown parameter gives. */
    private static String difference(Baseline b, Exchange x, String marker, boolean reflectsAnything) {
        if (!x.ok()) return null;
        if (x.status() != b.status) return "status " + b.status + " → " + x.status();
        if (!Text.nz(x.response().header("Location")).replaceAll("[?].*", "").equals(b.location)) return "redirect target changed";
        if (!reflectsAnything && x.body().contains(marker)) return "the value is reflected in the response";
        double s = Similarity.score(b.body, clean(x.body(), marker));
        return s < b.noise - 0.04 ? "different content (similarity " + String.format("%.2f", s) + ")" : null;
    }

    @Override
    public void run(ScanContext ctx) {
        int max = ctx.optInt("max", 220, 10, 2000);
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest base = RawRequest.parse(ep.latest().request);
            String marker = "ob" + Probes.letters(6);
            // unknown names in the same number, so that a limit on parameters or an echo of the URL is part of the baseline
            Exchange a = ctx.send(ep, with(base, bogus(marker))), b = ctx.send(ep, with(base, bogus(marker)));
            if (!a.ok() || !b.ok() || a.status() != b.status()) {
                ctx.log(ep.method + " " + ep.path + ": unstable, skipped");
                ctx.progress();
                continue;
            }
            Baseline bl = new Baseline(a.status(), Text.nz(a.response().header("Location")).replaceAll("[?].*", ""), clean(a.body(), marker), Similarity.score(clean(a.body(), marker), clean(b.body(), marker)));
            boolean echo = a.body().contains(marker);
            List<String> found = new ArrayList<>();
            List<String> names = names(ep, max);
            for (String value : List.of(marker, "1")) {
                List<List<String>> queue = new ArrayList<>();
                for (int i = 0; i < names.size(); i += CHUNK) queue.add(names.subList(i, Math.min(names.size(), i + CHUNK)));
                while (!queue.isEmpty() && !ctx.cancelled() && found.size() < 12) {
                    List<String> part = new ArrayList<>(queue.remove(queue.size() - 1));
                    part.removeAll(found);
                    if (part.isEmpty()) continue;
                    Map<String, String> add = new LinkedHashMap<>();
                    part.forEach(n -> add.put(n, value));
                    Exchange x = ctx.send(ep, with(base, add));
                    String d = difference(bl, x, marker, echo);
                    if (d == null) continue;
                    if (part.size() > 1) {
                        queue.add(part.subList(0, part.size() / 2));
                        queue.add(part.subList(part.size() / 2, part.size()));
                        continue;
                    }
                    Exchange again = ctx.send(ep, with(base, add)), control = ctx.send(ep, with(base, Map.of("ob" + Probes.letters(5), value)));
                    if (difference(bl, again, marker, echo) == null || difference(bl, control, marker, echo) != null) continue;
                    String n = part.get(0);
                    found.add(n);
                    boolean telling = TELLING.contains(n.toLowerCase());
                    ctx.finding(Finding.of(telling ? "low" : "info", "Hidden parameter “" + n + "”").endpoint(ep).at((Text.blank(base.body) ? "query:" : "body:") + n, n + "=" + value).confidence("firm").evidence(d)
                            .detail("The application reacts to a parameter that normal traffic does not use. Unknown names have no such effect. Test it for the class its name suggests"
                                    + (telling ? ": it may switch on debugging, change roles or prices, or take a URL or file name." : "."))
                            .remediation("Ignore parameters that are not meant for this client, and authorize those that are.").exchange(again));
                }
            }
            ctx.progress();
        }
    }

    private static Map<String, String> bogus(String marker) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < CHUNK; i++) m.put("ob" + Probes.letters(5), marker);
        return m;
    }
}
