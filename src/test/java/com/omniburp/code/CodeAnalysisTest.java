package com.omniburp.code;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.model.Header;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CodeAnalysisTest {
    private static final String BUNDLE = "!function(e,t){\"use strict\";var n=\"https://shop.test\",r=\"AKIAIOSFODNN7EXAMPLQ\";"
            + "function o(e){return axios.get(\"/api/v2/users/\"+e.userId+\"/orders\",{params:{page:1,sort:\"asc\"}})}"
            + "function i(e){return fetch(`/api/v2/orders/${encodeURIComponent(e.orderId)}/refund`,{method:\"POST\",headers:{a:1},body:JSON.stringify({amount:e.a,reason:\"x\"})})}"
            + "function a(e){return fetch(\"/api/internal/export?table=\".concat(e,\"&format=csv\"))}"
            + "function u(){var e=new XMLHttpRequest;e.open(\"DELETE\",\"/api/v2/session\")}"
            + "$.ajax({type:\"PUT\",url:\"/Handlers/Save.ashx?id=\"+q,data:{note:1}});new WebSocket(\"wss://shop.test/live\");"
            + "s.innerHTML=decodeURIComponent(location.hash.slice(1));if(e.isAdmin){t.push(\"/admin/panel\")}"
            + "window.addEventListener(\"message\",function(e){eval(e.data)});var img=\"/static/logo.png\",mt=\"application/json\",re=/a\\/b/g,w=\"http://www.w3.org/2000/svg\","
            + "cdn=\"https://files.shop-cdn.test/up\";var apiKey=\"your-api-key-here\",clientSecret=\"9f8Kq2LmZx71\"}();\n//# sourceMappingURL=main.js.map";

    private static ObservedExchange js(String url, String type, String body) {
        ObservedExchange e = ObservedExchange.of("GET", url, 200, body);
        e.responseHeaders.clear();
        e.responseHeaders.add(new Header("Content-Type", type));
        e.inScope = true;
        return e;
    }

    private static CodeBase wait(CodeBase c) throws Exception {
        for (int i = 0; i < 200 && c.busy(); i++) Thread.sleep(20);
        assertFalse(c.busy());
        return c;
    }

    private static CodeFile file(String name, String text) {
        CodeFile f = new CodeFile("x", name, CodeFile.Source.FOLDER, null, CodeAnalyzer.language(name), text);
        f.hits = CodeAnalyzer.analyse(f);
        return f;
    }

    private static Set<String> values(CodeFile f, String type) {
        return f.hits.stream().filter(h -> h.type().equals(type)).map(h -> (h.method() == null ? "" : h.method() + " ") + h.value()).collect(Collectors.toSet());
    }

    @Test
    void routesParametersAndLeadsOfAMinifiedBundle() throws Exception {
        ApiRepository repo = new ApiRepository();
        CodeBase code = new CodeBase(repo, x -> { });
        repo.setTap(code::observe);
        ObservedExchange seen = ObservedExchange.of("GET", "https://shop.test/api/v2/users/42/orders", 200, "[]");
        seen.inScope = true;
        repo.record(seen);
        repo.record(js("https://shop.test/static/main.js", "application/javascript", BUNDLE));
        wait(code);
        List<CodeBase.Route> rs = code.routes(f -> true);
        Set<String> got = rs.stream().map(r -> r.method + " " + r.path + " " + r.params + (r.seen ? " seen" : "")).collect(Collectors.toSet());
        assertEquals(Set.of("GET /api/v2/users/{userId}/orders [page, sort] seen", "POST /api/v2/orders/{orderId}/refund [amount, reason]", "GET /api/internal/export [format, table]",
                "DELETE /api/v2/session []", "PUT /Handlers/Save.ashx [id, note]", "WS /live []", "null /admin/panel []"), got);
        assertEquals("/admin/panel", rs.get(0).path, "unseen and interesting first");

        List<CodeHit> secrets = code.hits(f -> true, "secret", null);
        assertEquals(Set.of("AKIAIOSFODNN7EXAMPLQ", "9f8Kq2LmZx71"), secrets.stream().map(CodeHit::value).collect(Collectors.toSet()));
        assertFalse(Json.write(code.overview()).contains("AKIAIOSFODNN7EXAMPLQ"), "the dashboard shows credentials shortened");
        assertTrue(code.hits(f -> true, "sink", null).stream().anyMatch(h -> h.severity().equals("medium") && h.title().contains("URL data nearby")));
        assertEquals(1, code.hits(f -> true, "message", null).size());
        assertTrue(code.hits(f -> true, "access", null).stream().anyMatch(h -> h.snippet().contains("isAdmin")));
        assertEquals(List.of("files.shop-cdn.test/up"), code.hits(f -> true, "host", null).stream().map(CodeHit::value).toList());
        assertEquals(List.of("https://shop.test/static/main.js.map"), code.missing(f -> true));
        assertTrue(code.parameterNames("https://shop.test", 20).containsAll(List.of("amount", "format", "table", "note")));

        // the map brings back the original files
        ObjectNode map = Json.obj().put("version", 3);
        map.putArray("sources").add("webpack://shop/./src/api/admin.ts").add("webpack://shop/node_modules/x/index.js");
        map.putArray("sourcesContent").add("export const purge = (id: string) => http.delete(`/api/admin/cache/${id}`);\n// TODO: remove hard-coded password check\n").add("module.exports = '/not/ours/at/all';");
        repo.record(js("https://shop.test/static/main.js.map", "application/json", Json.write(map)));
        wait(code);
        assertTrue(code.missing(f -> true).isEmpty());
        CodeFile src = code.files(f -> f.source == CodeFile.Source.MAP).get(0);
        assertEquals("https://shop.test/static/main.js.map → src/api/admin.ts", src.name);
        assertEquals(Set.of("DELETE /api/admin/cache/{id}"), values(src, "route"));
        assertEquals(1, src.counts().get("comment"));
        assertEquals("2: // TODO: remove hard-coded password check\n", src.read(2, 1, 1, 500));
        assertEquals(1, code.search(f -> true, "purge\\s*=", true, 10).size());
        assertThrows(IllegalArgumentException.class, () -> code.search(f -> true, "(", true, 10));
        code.shutdown();
    }

    @Test
    void pagesGiveFormsLinksAndInlineScripts() throws Exception {
        CodeBase code = new CodeBase(new ApiRepository(), x -> { });
        code.observe(js("https://shop.test/account/index.aspx?x=1", "text/html", "<html><script src='/js/app.js'></script><form action='Save.aspx' method='post'><input name=\"nick\"><input name='__VIEWSTATE'></form>"
                + "<a href='/orders/7?tab=all&amp;debug=0'>o</a><a href='https://other.test/x'>x</a><script>\nvar token='abc';fetch('/api/me/settings');document.write(location.search);\n</script></html>"));
        wait(code);
        Set<String> got = code.routes(f -> true).stream().map(r -> r.method + " " + r.path + " " + r.params).collect(Collectors.toSet());
        assertEquals(Set.of("POST /account/Save.aspx [__VIEWSTATE, nick]", "GET /orders/7 [debug, tab]", "GET /api/me/settings []"), got);
        assertEquals(List.of("https://shop.test/js/app.js"), code.missing(f -> true));
        code.shutdown();
    }

    @Test
    void serverCodeOfCommonLanguages() {
        CodeFile f = file("src/UserController.java", "@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n  @GetMapping(\"/{id}\")\n  User get(@PathVariable String id, HttpServletRequest request) {\n"
                + "    return jdbc.query(\"SELECT * FROM users WHERE id = '\" + id + \"'\");\n  }\n  @PostMapping(value = \"/import\")\n  void in(InputStream s) { new ObjectInputStream(s).readObject(); }\n}\n");
        assertEquals(Set.of("GET /api/users/{id}", "POST /api/users/import"), values(f, "route"));
        assertTrue(f.hits.stream().anyMatch(h -> h.title().equals("SQL statement built from strings") && h.line() == 6 && h.severity().equals("high")));
        assertTrue(f.hits.stream().anyMatch(h -> h.title().equals("Unsafe deserialization")));

        f = file("app.py", "@app.route('/run/<int:job>', methods=['POST'])\ndef run(job):\n    os.system('tar ' + request.form['name'])\n    return render_template_string(request.args['t'])\n");
        assertEquals(Set.of("POST /run/{job}"), values(f, "route"));
        assertEquals(2, f.counts().get("danger"));

        f = file("server.js", "app.get('/file/:name', (req, res) => res.sendFile(path.join(base, req.params.name)));\nrouter.post('/login', h);\ndb.query(`SELECT * FROM t WHERE n='${req.query.n}'`);\n");
        assertTrue(values(f, "route").containsAll(Set.of("GET /file/{name}", "POST /login")));
        assertEquals(Set.of("File path from input", "SQL statement built from strings"), f.hits.stream().filter(h -> h.type().equals("danger")).map(CodeHit::title).collect(Collectors.toSet()));

        f = file("wwwroot/Admin/Export.aspx", "<%@ Page ValidateRequest=\"false\" %>\n<%= Request.QueryString[\"name\"] %>\n");
        assertTrue(values(f, "route").contains("/Admin/Export.aspx"));
        assertEquals(List.of("name"), f.hits.stream().filter(h -> h.title().equals("Page in the source")).findFirst().orElseThrow().params());
        assertEquals(2, f.counts().get("danger"));

        f = file("Api/OrdersController.cs", "[ApiController]\n[Route(\"api/[controller]\")]\npublic class OrdersController : ControllerBase {\n  [HttpGet(\"{id:int}\")] public X Get(int id) => _c.Orders.FromSqlRaw($\"SELECT * FROM o WHERE id={id}\");\n}");
        assertEquals(Set.of("GET /api/Orders/{id}"), values(f, "route"));
        assertNull(CodeAnalyzer.language("photo.png"));

        // ordinary code stays quiet
        f = file("Ok.java", "class Ok { String s = \"Please select an item from the list\"; String p = \"password\"; void a() { jdbc.query(\"SELECT * FROM users WHERE id = ?\", id); } }");
        assertTrue(f.hits.isEmpty(), () -> f("Ok.java", "").name + Json.write(file("Ok.java", "class Ok { String s = \"Please select an item from the list\"; }").hits));
    }

    private static CodeFile f(String n, String t) {
        return file(n, t);
    }

    @Test
    void localFolderIsReadWithoutSecretsAndDependencies(@TempDir Path dir) throws Exception {
        Files.createDirectories(dir.resolve("src"));
        Files.createDirectories(dir.resolve("node_modules/x"));
        Files.writeString(dir.resolve("src/app.js"), "app.get('/hidden', (req, res) => res.json({}));");
        Files.writeString(dir.resolve("node_modules/x/i.js"), "app.get('/dependency', x => 1);");
        Files.writeString(dir.resolve(".env"), "DB_PASSWORD=hunter2hunter2");
        Files.write(dir.resolve("blob.js"), new byte[]{0, 1, 2, 0});
        CodeBase code = new CodeBase(new ApiRepository(), x -> { });
        code.loadFolder(dir.toString());
        wait(code);
        assertEquals(List.of("src/app.js"), code.files(f -> true).stream().map(f -> f.name).toList());
        assertEquals(1, code.overview().path("folder").path("skippedSecret").asInt());
        assertThrows(IllegalArgumentException.class, () -> code.loadFolder("relative"));
        assertThrows(IllegalArgumentException.class, () -> code.loadFolder(dir.getRoot().toString()));
        code.loadFolder("");
        assertTrue(code.files(f -> true).isEmpty());
        code.shutdown();
    }

    /** The dashboard's own vendor files are realistic minified bundles: 1.5 MB must take seconds, not minutes, and give few false leads. */
    @Test
    void largeBundlesAreFast() throws Exception {
        long t0 = System.nanoTime();
        for (String n : List.of("cytoscape.min.js", "chart.umd.min.js", "bootstrap.bundle.min.js")) {
            String text = new String(CodeAnalysisTest.class.getResourceAsStream("/web/vendor/" + n).readAllBytes(), StandardCharsets.UTF_8);
            CodeFile f = new CodeFile("x", "https://a.test/" + n.replace("min.", ""), CodeFile.Source.TRAFFIC, "https://a.test", "js", text.repeat(3));
            f.hits = CodeAnalyzer.analyse(f);
            assertTrue(values(f, "route").size() <= 3, n + " " + values(f, "route"));
            assertTrue(values(f, "secret").isEmpty(), n + " " + values(f, "secret"));
        }
        assertTrue(System.nanoTime() - t0 < 15_000_000_000L, "took " + (System.nanoTime() - t0) / 1_000_000 + " ms");
    }
}
