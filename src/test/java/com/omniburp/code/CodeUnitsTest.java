package com.omniburp.code;

import com.omniburp.settings.AppSettings;
import com.omniburp.settings.SettingsStore;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Cutting code into audit units and keeping what was concluded about them. */
class CodeUnitsTest {
    private static CodeFile file(String name, String lang, String text) {
        CodeFile f = new CodeFile("f1", name, CodeFile.Source.TRAFFIC, "http://a.test", lang, text);
        f.hits = CodeAnalyzer.analyse(f);
        return f;
    }

    /** Every character that is not white space belongs to exactly one unit. */
    private static List<CodeUnits.Unit> covered(CodeFile f) {
        List<CodeUnits.Unit> l = f.units();
        int at = 0;
        for (CodeUnits.Unit u : l) {
            assertTrue(u.from() >= at, "overlap at " + u.from());
            assertTrue(f.text().substring(at, u.from()).isBlank(), "lost: " + f.text().substring(at, u.from()));
            at = u.to();
        }
        assertTrue(f.text().substring(at).isBlank(), "lost the end");
        return l;
    }

    private static String function(String name, int size) {
        return "function " + name + "(a,b){var s=\"}{'\",r=/[/}\\]]+/g;if(a){return b.replace(r,`x${a?`{${b}`:'}'}y`)}/* } */ " + ("s+=call" + name + "(a,s);").repeat(size / 16) + "return s}";
    }

    @Test
    void minifiedBundlesAreCutAtModulesAndFunctions() {
        StringBuilder sb = new StringBuilder("(self.webpackChunkapp=self.webpackChunkapp||[]).push([[179],{");
        for (int i = 0; i < 12; i++) sb.append(i == 0 ? "" : ",").append(100 + i).append(":(e,t,n)=>{\"use strict\";").append(function("load" + i, 3000)).append(function("save" + i, 2500)).append("t.x=load").append(i).append('}');
        sb.append(",999:e=>{e.exports={a:\"Minified React error #\",b:function(){return 1}};").append(function("scheduler", 3000)).append("}},e=>{e.O(0,[1],()=>e(e.s=5))}]);");
        CodeFile f = file("http://a.test/static/main.3f2a.js", "js", sb.toString());
        List<CodeUnits.Unit> l = covered(f);
        assertTrue(l.size() >= 12 && l.size() <= 40, l.size() + " units");
        for (int i = 0; i < 12; i++) {
            String n = "load" + i;
            CodeUnits.Unit u = l.stream().filter(x -> x.name().contains(n)).findFirst().orElseThrow();
            String text = f.text().substring(u.from(), u.to());
            assertTrue(text.contains("function " + n + "(") && u.size() <= 9000, n);
        }
        assertEquals(1, l.stream().filter(u -> "library".equals(u.skip())).count());
        assertTrue(l.stream().allMatch(u -> u.line() == 1 && f.offset(u.line(), u.column()) == u.from()));
    }

    @Test
    void sameCodeKeepsItsIdWhereverItMoves() {
        String fn = "async function pay(cart) {\n  const r = await fetch('/api/pay', {method: 'POST', body: JSON.stringify({total: cart.total})});\n  return r.json();\n}\n";
        String big = function("other", 9000) + "\n";
        CodeFile a = file("http://a.test/a.js", "js", big + fn + big.replace("other", "third")), b = file("http://a.test/b.js", "js", big.replace("other", "x1") + "\n\n\n" + fn.replace("  ", "    ") + big.replace("other", "third"));
        String id = a.units().stream().filter(u -> u.name().contains("pay")).findFirst().orElseThrow().id();
        assertTrue(b.units().stream().anyMatch(u -> u.id().equals(id)), "moved and re-indented");
    }

    @Test
    void otherLanguagesAndData() {
        StringBuilder py = new StringBuilder("import os\n\n");
        for (int i = 0; i < 6; i++) py.append("@app.route('/r").append(i).append("')\ndef view").append(i).append("(x):\n").append("    y = os.system('ls ' + x)\n".repeat(90)).append("\n\n");
        List<CodeUnits.Unit> l = covered(file("app.py", "python", py.toString()));
        assertEquals(6, l.size());
        assertTrue(l.get(3).name().startsWith("view3") && l.get(3).line() > l.get(2).endLine());
        StringBuilder java = new StringBuilder("package a;\nclass Orders {\n");
        for (int i = 0; i < 5; i++) java.append("  public Order find").append(i).append("(String id) throws Exception {\n").append("    db.query(\"select * from o where id=\" + id);\n".repeat(80)).append("  }\n");
        List<CodeUnits.Unit> j = covered(file("Orders.java", "java", java.append("}\n").toString())).stream().filter(u -> u.skip() == null).toList();
        assertEquals(5, j.size());
        assertTrue(j.get(2).outer().contains("class Orders"), j.get(2).outer());
        assertEquals("data", covered(file("http://a.test/ko.js", "js", "window.I18N={" + "\"key\":\"번역된 문장 (괄호) 입니다\",".repeat(300) + "\"z\":\"끝\"};")).get(0).skip());
        for (String odd : List.of("(((((", "}}}} var a = 1;", "'unterminated", "`${`${", "/* never closed", "a = b / c / d; e(/x)y/.test(f))", "")) covered(file("http://a.test/x.js", "js", odd.repeat(1) + "x(1);".repeat(3000)));
    }

    @Test
    void originalsReplaceTheirBundle() {
        ApiRepository repo = new ApiRepository();
        CodeBase code = new CodeBase(repo, x -> { });
        try {
            code.observe(js("http://a.test/app.min.js", "function a(b){document.getElementById('x').innerHTML=b}a(location.hash);\n//# sourceMappingURL=app.min.js.map"));
            code.observe(js("http://a.test/app.min.js.map", Json.write(Json.obj().put("version", 3).set("sources", Json.arr().add("webpack:///src/view.js").add("webpack:///node_modules/react/index.js")))
                    .replaceFirst("\\}$", ",\"sourcesContent\":[\"export function show(name) { document.getElementById('x').innerHTML = name; }\",\"module.exports = function react() { return 1; }\"]}")));
            code.observe(js("http://a.test/vendor.js", "function lib(q){return document.write(q)}lib(1)"));
            for (int i = 0; i < 100 && (code.busy() || code.files(f -> true).size() < 3); i++) Thread.sleep(20);
            List<CodeUnits.Unit> l = CodeUnits.of(code, f -> true);
            assertEquals(1, l.stream().filter(u -> u.skip() == null).count(), l.toString());
            assertTrue(l.stream().filter(u -> u.skip() == null).findFirst().orElseThrow().file().endsWith("src/view.js"));
            assertTrue(l.stream().anyMatch(u -> "minified".equals(u.skip())));
            assertTrue(l.stream().noneMatch(u -> u.file().contains("vendor")), "libraries are not audited");
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        } finally {
            code.shutdown();
        }
    }

    private static ObservedExchange js(String url, String body) {
        ObservedExchange x = ObservedExchange.of("GET", url, 200, body);
        x.responseHeaders = new java.util.ArrayList<>(List.of(new com.omniburp.model.Header("Content-Type", url.endsWith(".map") ? "application/json" : "application/javascript")));
        x.inScope = true;
        return x;
    }

    private static AuditStore.Result result(String unit, String verdict) {
        AuditStore.Result r = new AuditStore.Result();
        r.unit = unit;
        r.verdict = verdict;
        return r;
    }

    private static AuditStore.Issue issue(String title, String severity) {
        AuditStore.Issue i = new AuditStore.Issue();
        i.title = title;
        i.severity = severity;
        i.file = "a.js";
        return i;
    }

    private static AuditStore store(Path project) {
        AuditStore s = new AuditStore(x -> { });
        s.open(new com.omniburp.project.Folder(project));
        return s;
    }

    @Test
    void resultsSurviveARestart(@TempDir Path dir) throws Exception {
        AuditStore s = store(dir);
        AuditStore.Issue i = s.record("http://a.test", result("u1", "vulnerable"), List.of(issue("DOM XSS", "high"), issue("Open redirect", "low"))).get(0);
        s.record("http://a.test", result("u2", "clean"), List.of());
        s.record("https://b.test:8443", result("u1", "vulnerable"), List.of(issue("SQL injection", "critical")));
        s.update(i.id, x -> x.status = "verified");
        AuditStore again = store(dir);
        assertEquals("clean", again.result("http://a.test", "u2").verdict);
        assertNull(again.result("https://b.test:8443", "u2"));
        assertEquals(List.of("SQL injection", "DOM XSS", "Open redirect"), again.issues().stream().map(x -> x.title).toList());
        assertEquals("verified", again.issue(i.id).status);
        // a second audit replaces what it no longer finds, but not what was settled
        again.record("http://a.test", result("u1", "clean"), List.of());
        assertEquals(List.of("SQL injection", "DOM XSS"), again.issues().stream().map(x -> x.title).toList());
        again.clear("http://a.test");
        assertNull(store(dir).result("http://a.test", "u2"));
        assertNotNull(store(dir).result("https://b.test:8443", "u1"));
        // a damaged file does not stop OmniBurp from loading
        Files.writeString(dir.resolve("audits").resolve("broken.json"), "{");
        assertEquals(1, store(dir).issues().size());
    }

    @Test
    void sarifReportsBecomeLeads() throws Exception {
        CodeBase code = new CodeBase(new ApiRepository(), x -> { });
        AppSettings settings = new AppSettings(SettingsStore.memory());
        try {
            code.observe(js("http://a.test/js/view.js", "var h = location.hash;\nfunction show() {\n  document.body.innerHTML = h;\n}\nshow();\n"));
            for (int i = 0; i < 100 && code.files(f -> true).isEmpty(); i++) Thread.sleep(20);
            Sast sast = new Sast(code, new Toolchain(settings), settings);
            // shaped like CodeQL's output: severity as a score, CWE as a tag, and the path the data takes
            String sarif = """
                    {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"js/xss","shortDescription":{"text":"Client-side cross-site scripting"},"properties":{"security-severity":"7.8","tags":["security","external/cwe/cwe-079"]}}]}},
                    "results":[{"ruleId":"js/xss","message":{"text":"Cross-site scripting vulnerability due to [user-provided value](1)."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"js/view.js"},"region":{"startLine":3,"startColumn":29,"endColumn":30}}}],
                    "codeFlows":[{"threadFlows":[{"locations":[{"location":{"physicalLocation":{"artifactLocation":{"uri":"js/view.js"},"region":{"startLine":1}}}},{"location":{"physicalLocation":{"artifactLocation":{"uri":"js/view.js"},"region":{"startLine":3}}}}]}]}]},
                    {"ruleId":"js/xss","message":{"text":"elsewhere"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"other.js"},"region":{"startLine":1}}}]}]}]}""";
            assertEquals(1, sast.importSarif(sarif));
            CodeHit h = code.hits(f -> true, "sast", null).get(0);
            assertEquals("high", h.severity());
            assertEquals(3, h.line());
            assertEquals(List.of(29, 3, 30), List.of(h.column(), h.endLine(), h.endColumn()));
            assertEquals("h", h.match(), "exactly what the engine pointed at");
            assertTrue(h.value().contains("CWE-79") && h.value().contains("view.js:1 → view.js:3"), h.value());
            assertEquals(1, sast.importSarif(sarif), "importing again replaces");
            assertEquals(1, code.hits(f -> true, "sast", null).size());
            assertFalse(CodeUnits.leads(code.files(f -> true).get(0), code.files(f -> true).get(0).units().get(0)).isEmpty());
            sast.shutdown();
        } finally {
            code.shutdown();
        }
    }
}
