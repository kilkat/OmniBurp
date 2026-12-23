package com.omniburp;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.collect.Operations;
import com.omniburp.fuzz.FuzzAnalyzer;
import com.omniburp.fuzz.FuzzJob;
import com.omniburp.fuzz.FuzzRequest;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.lab.ProtocolCrawler;
import com.omniburp.lab.ProtocolLab;
import com.omniburp.model.Endpoint;
import com.omniburp.model.Header;
import com.omniburp.net.BodyFormat;
import com.omniburp.net.HttpSender;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.RawRequest;
import com.omniburp.openapi.OpenApiExporter;
import com.omniburp.scan.Finding;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanJob;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static com.omniburp.lab.ProtocolCrawler.BOUNDARY;
import static com.omniburp.lab.ProtocolCrawler.multipart;
import static com.omniburp.lab.ProtocolCrawler.soap;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Scope-driven capture of every kind of traffic, and that each captured kind can actually be scanned and fuzzed. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Execution(ExecutionMode.CONCURRENT)
class CaptureCoverageTest {
    private ProtocolLab lab;
    private OmniBurpCore core;

    @BeforeAll
    void setUp() throws Exception {
        lab = new ProtocolLab();
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        new ProtocolCrawler(core.repo, lab).crawl();
    }

    @AfterAll
    void tearDown() {
        core.stop();
        lab.close();
    }

    private Endpoint ep(String path, String operation) {
        Endpoint e = core.repo.endpoints().stream().filter(x -> x.path.equals(path) && java.util.Objects.equals(operation, x.operation)).findFirst()
                .orElseThrow(() -> new AssertionError(path + " #" + operation + " not in "
                        + core.repo.endpoints().stream().map(x -> x.kind + " " + x.method + " " + x.display()).toList()));
        return core.repo.get(e.id);
    }

    private ScanJob scan(Endpoint e, String check) throws Exception {
        ObjectNode b = Json.obj();
        b.putArray("endpointIds").add(e.id);
        b.putArray("checks").add(check);
        ScanJob j = core.scans.submit(b);
        for (int i = 0; i < 1200 && !j.finished(); i++) Thread.sleep(50);
        assertEquals("done", j.status, j.full(null, null, null).toString());
        assertEquals("done", j.checks.get(0).status, j.full(null, null, null).toString());
        return j;
    }

    private FuzzJob fuzz(Endpoint e, List<String> points, List<String> sets) throws Exception {
        FuzzRequest r = new FuzzRequest();
        r.endpointIds = List.of(e.id);
        r.points = points;
        r.payload.type = "SMART";
        r.payload.sets = sets;
        r.threads = 8;
        FuzzJob j = core.fuzz.submit(r).get(0);
        for (int i = 0; i < 1200 && !j.finished(); i++) Thread.sleep(50);
        assertEquals("done", j.status, j.error);
        return j;
    }

    private static List<String> signals(FuzzJob j) {
        return j.results.stream().flatMap(r -> r.signals.stream()).distinct().sorted().toList();
    }

    // ------------------------------------------------------------------ policy

    private static ObservedExchange x(String method, String url, String ct, Boolean inScope) {
        ObservedExchange e = ObservedExchange.of(method, url, 200, null);
        if (ct != null) e.responseHeaders.add(new Header("Content-Type", ct));
        e.inScope = inScope;
        return e;
    }

    @Test
    void scopeDecidesWhatIsCollected() {
        ApiRepository repo = new ApiRepository();
        String[] mode = {"scope"};
        repo.setCaptureMode(() -> mode[0]);
        // in scope: everything, whatever it is
        assertTrue(repo.record(x("GET", "https://t.test/app.js", "application/javascript", true)));
        assertTrue(repo.record(x("GET", "https://t.test/logo.png", "image/png", true)));
        assertTrue(repo.record(x("GET", "https://t.test/home", "text/html", true).header("Sec-Fetch-Dest", "document")));
        assertTrue(repo.record(x("OPTIONS", "https://t.test/api/x", null, true)));
        assertTrue(repo.record(x("GET", "https://t.test/events", "text/event-stream", true)));
        assertTrue(repo.record(x("PROPFIND", "https://t.test/dav/", "application/xml", true)));
        assertTrue(repo.record(x("GET", "https://t.test/avatar?id=3", "image/png", true)));
        // out of scope: nothing
        assertFalse(repo.record(x("GET", "https://cdn.other/api/v1/x", "application/json", false)));
        Map<String, String> kinds = repo.endpoints().stream().collect(Collectors.toMap(e -> e.method + " " + e.path, e -> e.kind));
        assertEquals(Map.of("GET /app.js", "static", "GET /logo.png", "static", "GET /home", "page", "OPTIONS /api/x", "preflight",
                "GET /events", "stream", "PROPFIND /dav/", "api", "GET /avatar", "api"), kinds);
        assertEquals(1, repo.stats().path("outOfScope").asInt());
        // no scope defined: API-like traffic only, as before
        assertFalse(repo.record(x("GET", "https://n.test/site.css", "text/css", null)));
        assertTrue(repo.record(x("GET", "https://n.test/api/y", "application/json", null)));
        mode[0] = "all";
        assertTrue(repo.record(x("GET", "https://cdn.other/lib.js", "application/javascript", false)));
        mode[0] = "api";
        assertFalse(repo.record(x("GET", "https://t.test/other.js", "application/javascript", true)));
        assertTrue(repo.record(x("GET", "https://cdn.other/api/v1/x", "application/json", false)));
        // OmniBurp's own probes are never collected
        assertFalse(repo.record(x("GET", "https://t.test/api/probe", "application/json", true).header(ApiRepository.TOOL_HEADER, "sqli")));
    }

    @Test
    void unansweredRequestsAreCompletedLater() {
        ApiRepository repo = new ApiRepository();
        ObservedExchange pending = x("GET", "https://t.test/poll?since=5", null, true);
        pending.status = 0;
        assertTrue(repo.record(pending));
        Endpoint e = repo.get(repo.endpoints().get(0).id);
        assertEquals(1, e.hits);
        assertEquals(0, e.latest().status);
        assertTrue(e.params.containsKey("QUERY:since"));
        ObservedExchange late = x("GET", "https://t.test/poll?since=5", "application/json", true);
        late.responseBody = "{\"items\":[]}";
        late.lateResponse = true;
        assertTrue(repo.record(late));
        e = repo.get(e.id);
        assertEquals(1, e.hits, "the same request is not counted twice");
        assertEquals(200, e.latest().status);
        assertTrue(e.latest().response.contains("items"));
        assertFalse(e.responses.containsKey("0"));
    }

    // ------------------------------------------------------------------ parsing

    @Test
    void operationsSharingAUrlStaySeparate() {
        assertEquals("graphql", ep("/graphql", "query ById").kind);
        assertEquals("graphql", ep("/graphql", "query userByName").kind);
        assertEquals("soap", ep("/ws/UserService", "GetUser").kind);
        assertEquals("api", ep("/Orders.aspx", "btnFind").kind);
        assertNotNull(ep("/Orders.aspx", "btnSave"));
        assertEquals("websocket", ep("/live", "getUser").kind);
        assertEquals("WS", ep("/live", "getUser").method);
        assertEquals("page", ep("/search.jsp", null).kind);
        assertEquals("api", ep("/jsonp", null).kind);
        assertEquals("static", ep("/app.js", null).kind);
        assertEquals("rpc.add", Operations.detect(ObservedExchange.of("POST", "https://t.test/rpc", 200, null)
                .body("application/json", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"rpc.add\",\"params\":[1]}")));
        assertEquals("ctl00$grid", Operations.detect(ObservedExchange.of("POST", "https://t.test/List.aspx", 200, null)
                .body("application/x-www-form-urlencoded", "__EVENTTARGET=ctl00%24grid&__VIEWSTATE=x")));
        assertEquals("chat", Operations.message("42[\"chat\",{\"room\":1}]"));
        // both GraphQL operations survive in the OpenAPI document
        ObjectNode doc = OpenApiExporter.build(core.repo.endpoints(), new OpenApiExporter.Options(null, null, null));
        assertTrue(doc.path("paths").path("/graphql").path("post").has("requestBody"));
        assertFalse(doc.path("paths").has("/live"));
    }

    private static List<String> bodyPoints(Endpoint e) {
        return InsertionPoints.compute(e).stream().filter(p -> p.key.startsWith("BODY:")).map(p -> p.name).toList();
    }

    private static String inject(Endpoint e, String key, String value) {
        InsertionPoint p = InsertionPoints.compute(e).stream().filter(q -> q.key.equals(key)).findFirst().orElseThrow();
        return Probes.inject(InsertionPoints.baseRequest(e), p, value).body;
    }

    @Test
    void everyBodyFormatHasInsertionPoints() {
        Endpoint up = ep("/upload", null);
        assertEquals(List.of("owner", "doc@filename", "doc@content"), bodyPoints(up));
        assertEquals(multipart("bob'\"", "hello"), inject(up, "BODY:owner", "bob'\""), "only the field changes");
        Endpoint soap = ep("/ws/UserService", "GetUser");
        assertEquals(List.of("/Envelope/Body/GetUser/@version", "/Envelope/Body/GetUser/id"), bodyPoints(soap));
        assertEquals(soap("GetUser", "1&apos;&lt;x&gt;"), inject(soap, "BODY:/Envelope/Body/GetUser/id", "1'<x>"));
        Endpoint gql = ep("/graphql", "query userByName");
        assertEquals(List.of("/query", "/query#name"), bodyPoints(gql));
        assertEquals("{ userByName(name: \"a\\\"b'\") { id } }", Json.tree(inject(gql, "BODY:/query#name", "a\"b'")).path("query").asText());
        assertTrue(bodyPoints(ep("/graphql", "query ById")).contains("/variables/id"));
        Endpoint ws = ep("/live", "getUser");
        assertEquals("{\"type\":\"getUser\",\"id\":\"1'\"}", inject(ws, "BODY:/id", "1'"));
        assertTrue(InsertionPoints.compute(ws).stream().anyMatch(p -> p.key.equals("QUERY:room")));
        // Socket.IO frames keep their prefix
        RawRequest sio = RawRequest.parse("GET /s HTTP/1.1\r\nUpgrade: websocket\r\n\r\n42[\"chat\",{\"room\":1}]");
        InsertionPoint room = new InsertionPoint(com.omniburp.model.ParamLocation.BODY, "/1/room", "1");
        assertEquals("42[\"chat\",{\"room\":7}]", RawRequest.parse(InsertionPoints.render(sio, List.of(room), p -> "7", null)).body);
        // unknown text formats are fuzzable as a whole
        RawRequest txt = RawRequest.parse("POST /x HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nline one\r\nline two");
        InsertionPoint raw = new InsertionPoint(com.omniburp.model.ParamLocation.BODY, BodyFormat.RAW_FIELD, "");
        assertEquals("zz", RawRequest.parse(InsertionPoints.render(txt, List.of(raw), p -> "zz", null)).body);
    }

    @Test
    void largeUploadsStayReplayable() {
        ApiRepository repo = new ApiRepository();
        ObservedExchange e = x("POST", "https://t.test/upload", "text/plain", true).body("multipart/form-data; boundary=" + BOUNDARY, multipart("alice", "Z".repeat(900_000)));
        assertTrue(repo.record(e));
        RawRequest r = InsertionPoints.baseRequest(repo.get(repo.endpoints().get(0).id));
        assertTrue(r.body.length() < 5000);
        assertTrue(r.body.endsWith("--" + BOUNDARY + "--\r\n"), "still a well-formed multipart body");
        assertEquals(3, BodyFormat.fields(r).size());
    }

    // ------------------------------------------------------------------ testing what was captured

    @Test
    void sqlInjectionIsFoundThroughEveryProtocol() throws Exception {
        for (Endpoint e : List.of(ep("/upload", null), ep("/ws/UserService", "GetUser"), ep("/graphql", "query ById"),
                ep("/graphql", "query userByName"), ep("/Orders.aspx", "btnFind"))) {
            ScanJob j = scan(e, "sqli");
            assertTrue(j.findingsCopy().stream().anyMatch(f -> f.title.startsWith("SQL injection")), e.kind + " " + e.display() + ": "
                    + j.full(null, null, null));
        }
        assertTrue(scan(ep("/Orders.aspx", "btnSave"), "sqli").findingsCopy().isEmpty(), "the safe postback stays quiet");
    }

    @Test
    void sqlInjectionIsFoundInWebSocketMessages() throws Exception {
        ScanJob j = scan(ep("/live", "getUser"), "sqli");
        assertFalse(j.findingsCopy().isEmpty(), j.full(null, null, null).toString());
        Finding ws = j.findingsCopy().get(0);
        assertTrue(ws.title.startsWith("SQL injection"));
        assertEquals("body:/id", ws.location);
        assertTrue(ws.response.contains("JdbcSQL"));
    }

    @Test
    void smartFuzzPicksOutTheInterestingResponses() throws Exception {
        FuzzJob page = fuzz(ep("/search.jsp", null), List.of("QUERY:q"), List.of());
        assertEquals("native", page.engine);
        assertTrue(signals(page).contains("reflected-html"), signals(page).toString());
        assertFalse(signals(page).stream().anyMatch(s -> s.startsWith("confirmed")), "an echoed payload is not an execution: " + signals(page));
        assertTrue(signals(fuzz(ep("/go", null), List.of("QUERY:next"), List.of())).contains("open-redirect"));
        FuzzJob ws = fuzz(ep("/live", "getUser"), List.of("BODY:/id"), List.of("sqli", "idor"));
        assertTrue(signals(ws).containsAll(List.of("sql-error", "boolean-diff", "other-object")), signals(ws).toString());
        List<String> others = ws.results.stream().filter(r -> r.signals.contains("other-object")).map(r -> r.payload.values().iterator().next()).sorted().toList();
        assertEquals(List.of("2", "3"), others, "ids without a row are not other people's objects");
        ObjectNode report = FuzzAnalyzer.report(ws, 5);
        assertTrue(report.path("anomalies").size() > 0 && report.path("anomalies").size() <= 5);
        assertTrue(report.path("anomalies").get(0).path("score").asInt() >= 65, report.toString());
        assertTrue(core.fuzz.detail(ws.id, report.path("anomalies").get(0).path("index").asInt()).path("response").asText().contains("HTTP/1.1 200"));
        FuzzJob safe = fuzz(ep("/Orders.aspx", "btnSave"), List.of("BODY:orderId"), List.of());
        assertTrue(safe.results.size() > 20 && safe.matched == 0, "constant responses are uninteresting: " + signals(safe));
    }

    @Test
    void ordinaryFuzzJobsWorkOnWebSockets() throws Exception {
        FuzzRequest r = new FuzzRequest();
        r.endpointIds = List.of(ep("/live", "getUser").id);
        r.points = List.of("BODY:/id");
        r.payload.custom = "1\n2\n3\n9";
        r.rules.matchRegex = "@lab\\.test";
        r.threads = 4;
        FuzzJob j = core.fuzz.submit(r).get(0);
        for (int i = 0; i < 600 && !j.finished(); i++) Thread.sleep(50);
        assertEquals("done", j.status, j.error);
        assertEquals("native", j.engine);
        assertEquals(4, j.results.size());
        assertEquals(3, j.matched, "rows exist for 1, 2 and 3");
    }

    @Test
    void refusedUpgradesAreReportedAsHttpResponses() throws Exception {
        Endpoint e = ep("/live", "getUser");
        RawRequest r = InsertionPoints.baseRequest(e);
        assertEquals(200, core.sender.send(new HttpSender.Target(e.host, e.port, false), r.toRaw()).status);
        r.removeHeader("Cookie");
        assertEquals(401, core.sender.send(new HttpSender.Target(e.host, e.port, false), r.toRaw()).status);
    }

    @Test
    void webSocketMessagesAreLogged() {
        Endpoint e = ep("/live", "getUser");
        assertEquals(4, e.messages.size(), "request, reply, ping and the binary frame");
        assertTrue(e.latest().response.contains("alice@lab.test"));
        assertTrue(e.messages.get(3).binary);
        assertTrue(RawRequest.parse(e.latest().request).body.contains("getUser"), "keep-alives do not replace the sample");
    }
}
