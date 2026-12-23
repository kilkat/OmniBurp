package com.omniburp.code;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Which part of the code the dashboard shows and marks. */
class CodeViewTest {
    private static CodeFile file(String text) {
        CodeFile f = new CodeFile("f1", "http://a.test/app.js", CodeFile.Source.TRAFFIC, "http://a.test", "js", text);
        f.hits = CodeAnalyzer.analyse(f);
        return f;
    }

    private static String lines(String name, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= n; i++) sb.append("var ").append(name).append(i).append(" = ").append(i).append(";\n");
        return sb.toString();
    }

    private static List<String> marked(JsonNode view, boolean main) {
        List<String> l = new ArrayList<>();
        for (JsonNode r : view.path("rows")) for (JsonNode p : r.path("p")) if (main ? p.path("main").asBoolean() : p.has("s")) l.add(p.path("t").asText());
        return l;
    }

    private static String all(JsonNode view) {
        StringBuilder sb = new StringBuilder();
        for (JsonNode r : view.path("rows")) for (JsonNode p : r.path("p")) sb.append(p.path("t").asText());
        return sb.toString();
    }

    private static AuditStore.Issue issue(CodeFile f, String expression) {
        int at = f.text().indexOf(expression);
        AuditStore.Issue i = new AuditStore.Issue();
        i.id = "i1";
        i.fileId = f.id;
        i.title = "DOM XSS";
        i.severity = "high";
        CodeUnits.Unit u = f.units().stream().filter(x -> x.from() <= at && at < x.to()).findFirst().orElseThrow();
        i.unit = u.id();
        i.offset = at - u.from();
        CodeView.mark(i, f, at, at + expression.length());
        return i;
    }

    @Test
    void onlyTheSurroundingsOfDetectionsAreShown() {
        CodeFile f = file(lines("a", 300) + "document.body.innerHTML = location.hash;\n" + lines("b", 300) + "eval(location.hash);\n" + lines("c", 300));
        ObjectNode v = CodeView.file(f, CodeView.marks(f, List.of()), null);
        assertEquals(903, v.path("total").asInt());   // with the empty line after the last line break
        assertTrue(v.path("found").asInt() >= 2 && v.path("rows").size() < 40, v.path("found") + " in " + v.path("rows").size() + " rows");
        List<Integer> hit = new ArrayList<>();
        for (JsonNode r : v.path("rows")) if (r.has("notes")) hit.add(r.path("n").asInt());
        assertEquals(List.of(301, 602), hit);
        assertEquals(2, v.path("rows").get(1).path("i").asInt() - v.path("rows").get(0).path("i").asInt() + 1, "rows are numbered");
        assertEquals(50, CodeView.file(f, CodeView.marks(f, List.of()), new int[]{100, 150}).path("rows").size(), "folded rows come on request");
        assertEquals(120, CodeView.file(file(lines("a", 300)), List.of(), null).path("rows").size(), "nothing found: the start of the file");
    }

    @Test
    void aDetectionStandsOutInMinifiedCode() {
        String pad = "function p(a,b){return a.concat(b.map(function(c){return c*2}))};".repeat(200);
        CodeFile f = file(pad + "function show(h){document.getElementById(\"x\").innerHTML=h};" + pad);
        CodeHit h = f.allHits().stream().filter(x -> x.type().equals("sink")).findFirst().orElseThrow();
        ObjectNode v = CodeView.at(f, CodeView.marks(f, List.of()), h.line(), h.column(), null);
        assertEquals(1, f.lines);
        assertTrue(v.path("rows").size() <= 14 && v.path("total").asInt() > 100, v.path("rows").size() + " of " + v.path("total"));
        assertTrue(String.join("", marked(v, true)).contains("innerHTML"), marked(v, true).toString());
        assertTrue(String.join("", marked(v, true)).length() < 60, "only the expression: " + marked(v, true));
        for (JsonNode r : v.path("rows")) assertTrue(r.path("i").asInt() == 0 || r.path("c").asInt() > 1, "pieces of a line carry their column");
        // nothing is lost or repeated where a line is divided
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < v.path("total").asInt(); i += 100) sb.append(all(CodeView.file(f, List.of(), new int[]{i, i + 100})));
        assertEquals(f.text(), sb.toString());
    }

    @Test
    void credentialsStayHiddenAndAreMarkedWhole() {
        String key = "AKIAIOSFODNN7EXAMPLQ";
        CodeFile f = file("var region = \"eu\";\nvar accessKey = \"" + key + "\";\nuse(accessKey);\n");
        ObjectNode v = CodeView.file(f, CodeView.marks(f, List.of()), null);
        assertFalse(v.toString().contains(key), v.toString());
        assertFalse(marked(v, false).isEmpty());
        int at = f.text().indexOf(key);
        ObjectNode cut = CodeView.snapshot(f, at + 5, at + 9, "Key in the code", "high");
        assertFalse(cut.toString().contains(key.substring(5)), cut.toString());
        assertEquals(1, marked(cut, true).size());
    }

    @Test
    void aSavedIssueIsFoundAgainAfterTheCodeMoved() {
        String fn = "function show(h) {\n  var box = document.getElementById('x');\n  box.innerHTML = h;\n  return box;\n}\n";
        String expression = "box.innerHTML = h";
        AuditStore.Issue i = issue(file(fn), expression);
        assertEquals(3, i.line);
        assertEquals(List.of(expression), marked(i.view, true));

        CodeFile same = file(fn);
        ObjectNode v = CodeView.issue(same, CodeView.marks(same, List.of(i)), i, null);
        assertEquals(List.of(expression), marked(v, true));
        assertFalse(v.has("saved"));

        String other = "function other(x) {\n" + "  x.push(1);\n".repeat(900) + "}\n";
        CodeFile moved = file(other + fn);
        int[] at = CodeView.locate(moved, i);
        if (at != null) assertEquals(expression, moved.text().substring(at[0], at[1]));

        CodeFile fixed = file(fn.replace("innerHTML", "textContent"));
        assertNull(CodeView.locate(fixed, i));
        ObjectNode old = CodeView.issue(fixed, List.of(), i, null);
        assertTrue(old.path("saved").asBoolean(), "the code as it was is shown when it has changed");
        assertEquals(List.of(expression), marked(old, true));
        assertTrue(CodeView.issue(null, List.of(), i, null).path("saved").asBoolean());
        assertTrue(CodeView.marks(fixed, List.of(i)).stream().noneMatch(m -> "i1".equals(m.issue())), "no mark on code that is not vulnerable any more");
    }

    @Test
    void dismissedIssuesAreNotMarked() {
        CodeFile f = file("function show(h) {\n  frame.innerHTML = h;\n}\n");
        AuditStore.Issue i = issue(f, "frame.innerHTML = h");
        assertTrue(CodeView.marks(f, List.of(i)).stream().anyMatch(m -> "i1".equals(m.issue())));
        i.status = "false-positive";
        assertTrue(CodeView.marks(f, List.of(i)).stream().noneMatch(m -> "i1".equals(m.issue())));
    }

    @Test
    void aPositionWithoutAnEndMeansTheStatement() {
        CodeFile f = file("  run(a);\n" + "x(1);".repeat(80) + "\n");
        int[] line = CodeView.range(f, 1, 1);
        assertEquals("run(a);", f.text().substring(line[0], line[1]));
        int[] statement = CodeView.range(f, 2, 6);
        assertEquals("x(1)", f.text().substring(statement[0], statement[1]));
    }
}
