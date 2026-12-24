package com.omniburp.code;

import com.omniburp.OmniBurpCore;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Which code belongs to an endpoint. */
class CodeScopeTest {
    private static final String SITE = "http://app.test";
    private static final String PAD = "  // " + "keeps this function a unit of its own ".repeat(220) + "\n";
    private OmniBurpCore core;

    @BeforeEach
    void setUp() throws Exception {
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        record("GET", SITE + "/account/12", "text/html", "<html><body><script src=\"/js/account.js\"></script><script>var user = location.search.slice(1); document.getElementById('x').innerHTML = user; load(user);</script></body></html>");
        record("GET", SITE + "/js/account.js", "application/javascript", fn("load", "return fetch('/api/users/' + id).then((r) => r.json());") + fn("save", "return fetch('/api/users/' + id, { method: 'PUT', body: JSON.stringify(id) });") + fn("ping", "return fetch('/api/ping');"));
        record("GET", SITE + "/js/client.js", "application/javascript", fn("invoices", "return http.get('/invoices/list', { params: { id } });") + fn("other", "return id + 1;"));
        record("GET", "http://cdn.test/widget.js", "application/javascript", fn("track", "return fetch('http://app.test/api/track?id=' + id);") + fn("foreign", "return fetch('/api/ping');"));
        record("GET", SITE + "/api/users/12", "application/json", "{}");
        record("PUT", SITE + "/api/users/12", "application/json", "{}");
        record("GET", SITE + "/api/ping", "application/json", "{}");
        record("GET", SITE + "/api/v2/invoices/list?id=1", "application/json", "{}");
        record("GET", SITE + "/api/track?id=1", "application/json", "{}");
        record("GET", SITE + "/api/lonely", "application/json", "{}");
        for (int i = 0; i < 200 && core.code.busy(); i++) Thread.sleep(20);
    }

    @AfterEach
    void tearDown() {
        core.stop();
    }

    private static String fn(String name, String body) {
        return "async function " + name + "(id) {\n" + PAD + "  " + body + "\n}\n";
    }

    private void record(String method, String url, String type, String body) {
        ObservedExchange x = ObservedExchange.of(method, url, 200, type);
        x.responseBody = body;
        x.inScope = true;
        core.repo.record(x);
    }

    private String id(String method, String path) {
        return core.repo.endpoints().stream().filter(e -> e.method.equals(method) && CodeBase.matches(path, e.path)).findFirst().orElseThrow(() -> new AssertionError(path)).id;
    }

    /** Names of the functions a scope covers, with the reason. */
    private Set<String> pick(CodeScope s) {
        Set<String> l = new TreeSet<>();
        for (CodeScope.Pick p : s.pick(core.code, core.repo, f -> true)) {
            String text = core.code.file(p.unit().fileId()).text().substring(p.unit().from(), p.unit().to());
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("async function (\\w+)|(var user)").matcher(text);
            while (m.find()) l.add((m.group(1) == null ? "inline" : m.group(1)) + ":" + p.why());
        }
        return l;
    }

    private Set<String> api(String method, String path) {
        return pick(new CodeScope(Set.of(id(method, path)), Set.of(), Set.of()));
    }

    @Test
    void theCodeThatCallsAnApi() {
        assertEquals(Set.of("load:calls"), api("GET", "/api/users/12"), "the method tells load and save apart");
        assertTrue(api("PUT", "/api/users/12").contains("save:calls"));
        assertEquals(Set.of("ping:calls", "foreign:calls"), api("GET", "/api/ping"), "a script of a CDN runs in the page and means its site");
        assertEquals(Set.of("track:calls"), api("GET", "/api/track"), "called from another site with the full address");
        assertEquals(Set.of("invoices:similar"), api("GET", "/api/v2/invoices/list"), "the base URL is set elsewhere");
        assertEquals(Set.of(), api("GET", "/api/lonely"));
    }

    @Test
    void aPageMeansItsScripts() {
        assertEquals(Set.of("inline:response", "load:loaded", "save:loaded", "ping:loaded"), api("GET", "/account/12"));
        assertEquals(Set.of("load:response", "save:response", "ping:response"), api("GET", "/js/account.js"));
    }

    @Test
    void singleFilesAndUnits() {
        CodeFile f = core.code.files(x -> x.name.endsWith("client.js")).get(0);
        CodeUnits.Unit u = f.units().stream().filter(x -> x.name().contains("other")).findFirst().orElseThrow();
        assertEquals(Set.of("invoices:file", "other:file"), pick(CodeScope.of(Json.tree("{\"fileIds\":[\"" + f.id + "\"]}"))));
        CodeScope s = CodeScope.of(Json.tree("{\"unitIds\":[\"" + u.id() + "\"],\"endpointIds\":[\"" + id("GET", "/api/ping") + "\"]}"));
        assertEquals(Set.of("other:unit", "ping:calls", "foreign:calls"), pick(s), "selections add up");
        assertEquals(2, s.names(core.code, core.repo).size());
        assertNull(CodeScope.of(Json.tree("{}")), "no selection means everything");
        assertNull(CodeScope.of(Json.tree("{\"unitIds\":[]}")));
    }
}
