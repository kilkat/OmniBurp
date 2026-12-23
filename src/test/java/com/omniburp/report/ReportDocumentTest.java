package com.omniburp.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The files a report is written to. Their content comes from the tested site, so none of it may act as markup. */
class ReportDocumentTest {
    private static final String EVIL = "</td><script>alert(1)</script> & \"q\" 'a' \u0000\u0007 \ud83d end 한글 \ud83d\ude00";

    /** Every kind of block, with hostile text wherever text can be. */
    private static JsonNode doc() {
        String e = Json.write(EVIL);
        return Json.tree(("""
                {"lang":"ko","title":@,"blocks":[
                 {"type":"cover","kind":@,"title":@,"rows":[[@,@]],"note":@},
                 {"type":"h","level":1,"text":@},
                 {"type":"h","level":2,"id":"v1","sev":"high","label":@,"text":@},
                 {"type":"h","level":2,"id":"\\" onload=\\"x","sev":"high\\" onload=\\"x","label":"L","text":"T"},
                 {"type":"p","text":"**굵게** `코드`\\n둘째 줄","formatted":true},
                 {"type":"p","text":@,"formatted":true,"muted":true},
                 {"type":"counts","items":[{"sev":"critical","label":@,"n":2},{"sev":"info","label":"정보","n":0}]},
                 {"type":"kv","rows":[[@,{"text":@,"mono":true}]]},
                 {"type":"table","head":[@,"B"],"widths":[30,70],"rows":[[{"text":@,"to":"v1"},{"text":@,"sev":"low"}],["x",@]]},
                 {"type":"code","label":@,"text":@},
                 {"type":"code","label":"code","sev":"high","rows":[{"i":0,"n":6,"p":[{"t":@},{"t":@,"s":"high","main":true}]},{"i":1,"n":7,"p":[]}]},
                 {"type":"unknown","text":@}
                ]}""").replace("@", e));
    }

    @Test
    void htmlShowsHostileTextAsText() {
        String h = ReportHtml.render(doc());
        assertFalse(h.contains("<script"), h);
        assertFalse(h.contains("onload=\"x"), "neither ids nor class names carry foreign text");
        assertTrue(h.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;q&quot;"));
        assertTrue(h.contains("default-src 'none'"), "and the file itself forbids scripts and connections");
        assertFalse(h.matches("(?s).*(?:src|href)=\"(?!#).*"), "nothing is loaded from elsewhere");
        assertTrue(h.contains("<html lang=\"ko\">") && h.contains("<b>굵게</b> <code>코드</code><br>둘째 줄"));
        assertTrue(h.contains("id=\"v1\"") && h.contains("href=\"#v1\""));
        assertFalse(h.indexOf('\u0000') >= 0);
    }

    private static Map<String, byte[]> parts(byte[] docx) throws Exception {
        Map<String, byte[]> m = new LinkedHashMap<>();
        try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(docx))) {
            for (ZipEntry e; (e = z.getNextEntry()) != null; ) m.put(e.getName(), z.readAllBytes());
        }
        return m;
    }

    private static Document xml(byte[] b) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(new ByteArrayInputStream(b));
    }

    @Test
    void wordFileIsCompleteAndWellFormed() throws Exception {
        Map<String, byte[]> m = parts(ReportDocx.render(doc()));
        assertTrue(m.keySet().containsAll(java.util.List.of("[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/_rels/document.xml.rels")), m.keySet().toString());
        for (Map.Entry<String, byte[]> e : m.entrySet()) xml(e.getValue());
        Document d = xml(m.get("word/document.xml"));
        assertTrue(d.getDocumentElement().getTextContent().contains("</td><script>alert(1)</script> & \"q\" 'a'"));

        // a link needs its target, ids must be unique, and a table cell without a paragraph makes Word refuse the file
        NodeList marks = d.getElementsByTagNameNS("*", "bookmarkStart"), links = d.getElementsByTagNameNS("*", "hyperlink"), cells = d.getElementsByTagNameNS("*", "tc");
        TreeSet<String> names = new TreeSet<>(), ids = new TreeSet<>();
        for (int i = 0; i < marks.getLength(); i++) {
            names.add(marks.item(i).getAttributes().getNamedItem("w:name").getNodeValue());
            assertTrue(ids.add(marks.item(i).getAttributes().getNamedItem("w:id").getNodeValue()));
        }
        assertEquals(1, links.getLength());
        assertTrue(names.contains(links.item(0).getAttributes().getNamedItem("w:anchor").getNodeValue()), names.toString());
        for (int i = 0; i < cells.getLength(); i++) assertEquals("p", cells.item(i).getLastChild().getLocalName());

        // every part is declared and every relation leads to a part
        String types = new String(m.get("[Content_Types].xml"), "UTF-8"), rels = new String(m.get("word/_rels/document.xml.rels"), "UTF-8");
        for (String p : m.keySet()) if (p.startsWith("word/") && !p.endsWith(".rels")) assertTrue(types.contains("/" + p), p);
        var t = java.util.regex.Pattern.compile("Target=\"([^\"]+)\"").matcher(rels);
        while (t.find()) assertTrue(m.containsKey("word/" + t.group(1)), t.group(1));
    }

    @Test
    void anEmptyDocumentIsStillADocument() throws Exception {
        JsonNode none = Json.obj();
        assertTrue(ReportHtml.render(none).contains("<main>"));
        for (byte[] b : parts(ReportDocx.render(none)).values()) xml(b);
    }

    @Test
    void longMessagesKeepTheirProof() {
        String body = "HTTP/1.1 200\n\n" + "a".repeat(5000) + "uid=0(root)" + "b".repeat(5000);
        String s = ReportData.excerpt(body, "uid=0(root)", 1200);
        assertTrue(s.startsWith("HTTP/1.1 200") && s.contains("uid=0(root)") && s.length() < 1400, s);
        assertEquals(2, s.split("\\[… \\d+ …]", -1).length - 1, "both gaps are shown");
        assertEquals("short", ReportData.excerpt("short", null, 1200));
        assertTrue(ReportData.excerpt(body, "not in there", 1200).endsWith("…]"));
    }
}
