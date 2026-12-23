package com.omniburp.idor;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.AuthDetector;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.model.Endpoint;
import com.omniburp.model.Header;
import com.omniburp.model.Param;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.HttpSender;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.project.Folder;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Replays captured requests with swapped sessions (cookies / tokens) and resource ids to detect
 * horizontal IDOR (another account's data returned) and vertical privilege escalation.
 */
public class IdorEngine {
    public static final String ORIGINAL = "original";
    public static final String ANON = "anon";
    private static final String FILE = "sessions.json";

    private final ApiRepository repo;
    private final HttpSender sender;
    private final Consumer<String> log;
    private volatile Folder folder = Folder.none();
    private final Map<String, IdorSession> sessions = Collections.synchronizedMap(new LinkedHashMap<>());

    public IdorEngine(ApiRepository repo, HttpSender sender, Consumer<String> log) {
        this.log = log;
        this.repo = repo;
        this.sender = sender;
        IdorSession anon = new IdorSession();
        anon.id = ANON;
        anon.name = "anonymous";
        anon.privilege = 0;
        anon.anonymous = true;
        sessions.put(anon.id, anon);
    }

    // ------------------------------------------------------------------ sessions

    public List<IdorSession> sessions() {
        synchronized (sessions) {
            return new ArrayList<>(sessions.values());
        }
    }

    public IdorSession saveSession(IdorSession s) {
        if (s.name == null || s.name.isBlank()) throw new IllegalArgumentException("Session name is required");
        if (s.id == null || s.id.isBlank()) s.id = "sess-" + Text.randomToken(3);
        if (ANON.equals(s.id)) throw new IllegalArgumentException("The anonymous session is built in");
        if (s.headers == null) s.headers = new ArrayList<>();
        s.anonymous = false;
        sessions.put(s.id, s);
        save();
        return s;
    }

    /** Shows the identities of another project; they hold its login cookies and are of no use elsewhere. */
    public void open(Folder f) {
        sessions.keySet().removeIf(k -> !ANON.equals(k));
        folder = f;
        try {
            JsonNode l = f.read(FILE);
            if (l != null) for (JsonNode n : l) {
                IdorSession s = Json.convert(n, IdorSession.class);
                if (!Text.blank(s.id) && !ANON.equals(s.id)) sessions.put(s.id, s);
            }
        } catch (IOException | RuntimeException e) {
            log.accept("Saved sessions could not be read: " + e.getMessage());
        }
    }

    private void save() {
        try {
            folder.write(FILE, sessions().stream().filter(s -> !s.anonymous).toList());
        } catch (IOException e) {
            log.accept("Sessions could not be saved: " + e.getMessage());
        }
    }

    public boolean deleteSession(String id) {
        if (ANON.equals(id)) return false;
        boolean known = sessions.remove(id) != null;
        if (known) save();
        return known;
    }

    // ------------------------------------------------------------------ scan

    /** Scan request. */
    public static class ScanRequest {
        public List<String> endpointIds = new ArrayList<>();
        public String ownerSessionId = ORIGINAL;
        public int ownerPrivilege = 1;
        public List<String> testSessionIds = new ArrayList<>();
        public boolean swapIds = true;
        public double threshold = 0.85;
    }

    /** One replayed request and its verdict. */
    public static class Row {
        public String endpointId;
        public String label;
        public String session;
        public String sessionName;
        public int privilege;
        public String kind;           // owner, session, id-swap
        public String swapped;        // "query:uid 1001 → 1002"
        public int ownerStatus;
        public int status;
        public int length;
        public double similarity;
        public String verdict;        // OWNER, SAME_AS_OWNER, ESCALATION, DENIED, DIFFERENT, ERROR
        public String severity;       // high, medium, low, info
        public String note;
        public String request;
        public String response;
    }

    /**
     * Replays one endpoint as the owner, as every test session and with swapped ids, streaming rows to
     * {@code sink}. Used by the Scanner's IDOR check.
     */
    public void scanEndpoint(Endpoint ep, ScanRequest req, Consumer<Row> sink, BooleanSupplier cancelled) {
        IdorSession owner = ORIGINAL.equals(req.ownerSessionId) || req.ownerSessionId == null ? null : sessions.get(req.ownerSessionId);
        if (req.ownerSessionId != null && !ORIGINAL.equals(req.ownerSessionId) && owner == null) throw new IllegalArgumentException("Unknown owner session");
        List<IdorSession> tests = new ArrayList<>();
        List<String> ids = req.testSessionIds == null || req.testSessionIds.isEmpty()
                ? sessions().stream().map(s -> s.id).toList() : req.testSessionIds;
        for (String id : ids) {
            IdorSession s = sessions.get(id);
            if (s != null && (owner == null || !s.id.equals(owner.id))) tests.add(s);
        }
        if (ep.latest() != null) scanEndpoint(sink, cancelled, ep, owner, req, tests);
    }

    private void scanEndpoint(Consumer<Row> sink, BooleanSupplier cancelled, Endpoint ep, IdorSession owner, ScanRequest req, List<IdorSession> tests) {
        RawRequest base = InsertionPoints.baseRequest(ep);
        HttpSender.Target target = new HttpSender.Target(ep.host, ep.port, "https".equalsIgnoreCase(ep.scheme));
        String label = ep.method + " " + ep.host + ep.path;
        int ownerPriv = owner == null ? req.ownerPrivilege : owner.privilege;
        RawRequest ownerReq = owner == null ? base.copy() : apply(base, owner);
        ownerReq.setHeader(ApiRepository.TOOL_HEADER, "idor");

        Row o = new Row();
        o.endpointId = ep.id;
        o.label = label;
        o.session = owner == null ? ORIGINAL : owner.id;
        o.sessionName = owner == null ? "original (" + Text.nz(ep.latest().sessionTag) + ")" : owner.name;
        o.privilege = ownerPriv;
        o.kind = "owner";
        RawResponse ownerResp = send(target, ownerReq, o);
        o.ownerStatus = o.status;
        o.verdict = ownerResp == null ? "ERROR" : "OWNER";
        o.severity = "info";
        if (ownerResp != null && (ownerResp.status < 200 || ownerResp.status >= 300)) {
            o.note = "Owner request did not succeed (" + ownerResp.status + "); comparisons are less reliable";
        }
        sink.accept(o);
        if (ownerResp == null) return;

        // Public endpoints: a request captured without credentials, or one the application itself calls anonymously, cannot be
        // "escalated", and per-user ids on an endpoint that answers anonymously are not access-controlled per user.
        boolean credentialed = AuthDetector.detect(ownerReq).present();
        boolean knownPublic = !credentialed || ep.anonSuccessHits > 0;
        IdorSession anonSession = sessions.get(ANON);
        RawResponse anonResp = null;
        if (anonSession != null && credentialed) {
            RawRequest ar = apply(base, anonSession);
            ar.setHeader(ApiRepository.TOOL_HEADER, "idor");
            try {
                anonResp = sender.send(target, ar.toRaw());
            } catch (Exception ignored) {
                // treated as not open
            }
        }
        boolean anonOpen = anonResp != null && anonResp.status >= 200 && anonResp.status < 300
                && ownerResp.status >= 200 && ownerResp.status < 300 && Similarity.score(ownerResp.body, anonResp.body) >= req.threshold;
        String publicNote = !credentialed ? "The captured request carries no credentials: the endpoint is public"
                : "The application itself calls this endpoint anonymously (observed in proxied traffic): treated as public";

        for (IdorSession s : tests) {
            if (cancelled.getAsBoolean()) return;
            RawRequest r = apply(base, s);
            r.setHeader(ApiRepository.TOOL_HEADER, "idor");
            Row row = new Row();
            row.endpointId = ep.id;
            row.label = label;
            row.session = s.id;
            row.sessionName = s.name;
            row.privilege = s.privilege;
            row.kind = "session";
            row.ownerStatus = ownerResp.status;
            RawResponse resp = send(target, r, row);
            if (resp != null) judge(row, ownerResp, resp, ownerPriv, s.privilege, req.threshold);
            if (knownPublic && ("ESCALATION".equals(row.verdict) || "SAME_AS_OWNER".equals(row.verdict))) {
                row.verdict = "PUBLIC";
                row.severity = "info";
                row.note = publicNote;
            }
            sink.accept(row);
        }

        if (req.swapIds) {
            List<InsertionPoint> pts = InsertionPoints.compute(ep).stream()
                    .filter(p -> p.idLike && p.location != ParamLocation.HEADER).limit(3).toList();
            for (InsertionPoint p : pts) {
                for (String alt : alternates(ep, p, 3)) {
                    if (cancelled.getAsBoolean()) return;
                    String rendered = InsertionPoints.render(ownerReq, List.of(p), x -> alt, "idor");
                    RawRequest r = RawRequest.parse(rendered);
                    Row row = new Row();
                    row.endpointId = ep.id;
                    row.label = label;
                    row.session = o.session;
                    row.sessionName = o.sessionName;
                    row.privilege = ownerPriv;
                    row.kind = "id-swap";
                    row.swapped = p.label() + " " + p.original + " → " + alt;
                    row.ownerStatus = ownerResp.status;
                    RawResponse resp = send(target, r, row);
                    if (resp != null) judgeSwap(row, ownerResp, resp, alt, ep.latest().sessionTag);
                    if ((knownPublic || anonOpen) && resp != null && resp.status >= 200 && resp.status < 300) {
                        row.verdict = "PUBLIC";
                        row.severity = "info";
                        row.note = (knownPublic ? publicNote : "The endpoint answers without credentials (see the anonymous result)")
                                + ", so its ids are not access-controlled per user";
                    }
                    sink.accept(row);
                }
            }
        }
    }

    /** Other observed values for the same parameter (other users' ids are the interesting ones). */
    private List<String> alternates(Endpoint ep, InsertionPoint p, int max) {
        List<String> out = new ArrayList<>();
        Param param = ep.params.get(p.location + ":" + p.name);
        if (param != null) {
            for (String v : param.examples) {
                if (!v.equals(p.original) && !out.contains(v)) out.add(v);
                if (out.size() >= max) return out;
            }
        }
        if (out.isEmpty() && Text.isInteger(p.original)) {
            long v = Long.parseLong(p.original);
            out.add(Long.toString(v + 1));
            if (v > 0) out.add(Long.toString(v - 1));
        }
        return out;
    }

    static void judge(Row row, RawResponse owner, RawResponse resp, int ownerPriv, int testPriv, double threshold) {
        int st = resp.status;
        if (st == 401 || st == 403 || isLoginRedirect(resp)) {
            row.verdict = "DENIED";
            row.severity = "info";
            return;
        }
        if (st >= 200 && st < 300) {
            row.similarity = round(Similarity.score(owner.body, resp.body));
            boolean ownerOk = owner.status >= 200 && owner.status < 300;
            if (ownerOk && row.similarity >= threshold) {
                if (testPriv < ownerPriv) {
                    row.verdict = "ESCALATION";
                    row.severity = "high";
                    row.note = "Lower-privileged session received the owner's response";
                } else if (testPriv == ownerPriv) {
                    row.verdict = "SAME_AS_OWNER";
                    row.severity = "medium";
                    row.note = "Another account at the same privilege received the owner's response (horizontal IDOR?)";
                } else {
                    row.verdict = "SAME_AS_OWNER";
                    row.severity = "info";
                    row.note = "Higher-privileged session (expected)";
                }
            } else {
                row.verdict = "DIFFERENT";
                row.severity = "low";
                row.note = "Succeeded with a different body — review manually";
            }
            return;
        }
        row.verdict = "DIFFERENT";
        row.severity = "info";
    }

    private void judgeSwap(Row row, RawResponse owner, RawResponse resp, String alt, String ownerTag) {
        int st = resp.status;
        if (st == 401 || st == 403 || st == 404 || isLoginRedirect(resp)) {
            row.verdict = "DENIED";
            row.severity = "info";
            return;
        }
        if (st >= 200 && st < 300) {
            row.similarity = round(Similarity.score(owner.body, resp.body));
            Set<String> owners = repo.sessionsForValue(alt);
            boolean foreign = owners.stream().anyMatch(t -> !t.equals(ownerTag) && !t.equals("anon"));
            if (foreign) {
                row.verdict = "SAME_AS_OWNER";
                row.severity = "high";
                row.note = "Resource id observed in another session (" + String.join(", ", owners) + ") was returned to this session";
            } else {
                row.verdict = "DIFFERENT";
                row.severity = "medium";
                row.note = "Swapped id was accepted (2xx) — ownership of the id is unknown; verify manually";
            }
            return;
        }
        row.verdict = "DIFFERENT";
        row.severity = "info";
    }

    private static boolean isLoginRedirect(RawResponse r) {
        if (r.status < 300 || r.status >= 400) return false;
        String loc = Text.nz(r.header("Location")).toLowerCase();
        return loc.contains("login") || loc.contains("signin") || loc.contains("auth");
    }

    private static double round(double d) {
        return Math.round(d * 1000) / 1000.0;
    }

    private RawResponse send(HttpSender.Target target, RawRequest req, Row row) {
        row.request = Text.truncate(req.toRaw(), 20_000);
        try {
            RawResponse resp = sender.send(target, req.toRaw());
            row.status = resp.status;
            row.length = resp.body == null ? 0 : resp.body.length();
            row.response = Text.truncate(resp.toRaw(), 20_000);
            return resp;
        } catch (Exception e) {
            row.verdict = "ERROR";
            row.severity = "info";
            row.note = e.getClass().getSimpleName() + ": " + e.getMessage();
            return null;
        }
    }

    /** Replaces the base request's credentials with the session's. */
    public static RawRequest apply(RawRequest base, IdorSession s) {
        RawRequest r = base.copy();
        List<String> drop = new ArrayList<>();
        for (Header h : r.headers) if (AuthDetector.isAuthHeader(h.name) && !h.name.equalsIgnoreCase("Cookie")) drop.add(h.name);
        drop.forEach(r::removeHeader);
        Map<String, String> cookies = new LinkedHashMap<>(r.cookies());
        cookies.keySet().removeIf(k -> AuthDetector.SESSION_COOKIE.matcher(k).matches());
        if (!s.anonymous) {
            for (Header h : s.headers) {
                if (h.name.equalsIgnoreCase("Cookie")) {
                    for (String part : h.value.split(";")) {
                        String p = part.trim();
                        int eq = p.indexOf('=');
                        if (eq > 0) cookies.put(p.substring(0, eq).trim(), p.substring(eq + 1).trim());
                    }
                } else {
                    r.setHeader(h.name, h.value);
                }
            }
        }
        r.setCookies(cookies);
        return r;
    }

    public void shutdown() {
        // nothing to stop: replays run on the scanner's threads
    }
}
