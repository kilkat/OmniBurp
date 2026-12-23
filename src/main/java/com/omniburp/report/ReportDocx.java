package com.omniburp.report;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** A report as a Word document (Office Open XML), made of real headings, tables and styles so that it can be edited further. */
public final class ReportDocx {
    /** A4 less the margins, in twentieths of a point. */
    private static final int WIDTH = 9638;
    private static final String NS = "xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"";
    private static final String XML = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
    private static final String MONO = "<w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\" w:cs=\"Consolas\" w:eastAsia=\"Malgun Gothic\"/>";

    private final StringBuilder sb = new StringBuilder(64 * 1024);
    private int bookmarks;

    private ReportDocx() {}

    public static byte[] render(JsonNode doc) {
        ReportDocx d = new ReportDocx();
        for (JsonNode b : doc.path("blocks")) d.block(b);
        String lang = doc.path("lang").asText("en").equals("ko") ? "ko-KR" : "en-US";
        String body = XML + "<w:document " + NS + "><w:body>" + d.sb
                + "<w:sectPr><w:footerReference w:type=\"default\" r:id=\"rId2\"/><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1247\" w:right=\"1134\" w:bottom=\"1134\" w:left=\"1134\" w:header=\"567\" w:footer=\"567\" w:gutter=\"0\"/><w:titlePg/></w:sectPr></w:body></w:document>";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(out)) {
            file(z, "[Content_Types].xml", XML + "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                    + "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
                    + "<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>"
                    + "<Override PartName=\"/word/footer1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml\"/>"
                    + "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/></Types>");
            file(z, "_rels/.rels", XML + "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
                    + "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/></Relationships>");
            file(z, "docProps/core.xml", XML + "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>" + esc(doc.path("title").asText()) + "</dc:title></cp:coreProperties>");
            file(z, "word/_rels/document.xml.rels", XML + "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
                    + "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer\" Target=\"footer1.xml\"/></Relationships>");
            file(z, "word/footer1.xml", XML + "<w:ftr " + NS + "><w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr>" + field("PAGE") + "<w:r><w:t xml:space=\"preserve\"> / </w:t></w:r>" + field("NUMPAGES") + "</w:p></w:ftr>");
            file(z, "word/styles.xml", styles(lang));
            file(z, "word/document.xml", body);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    private static void file(ZipOutputStream z, String name, String s) throws IOException {
        z.putNextEntry(new ZipEntry(name));
        z.write(s.getBytes(StandardCharsets.UTF_8));
        z.closeEntry();
    }

    private static String field(String code) {
        return "<w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:instrText xml:space=\"preserve\"> " + code + " </w:instrText></w:r><w:r><w:fldChar w:fldCharType=\"separate\"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType=\"end\"/></w:r>";
    }

    // ------------------------------------------------------------------ styles

    private static String styles(String lang) {
        return XML + "<w:styles " + NS + "><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Malgun Gothic\" w:hAnsi=\"Malgun Gothic\" w:eastAsia=\"Malgun Gothic\" w:cs=\"Malgun Gothic\"/><w:sz w:val=\"20\"/><w:szCs w:val=\"20\"/>"
                + "<w:lang w:val=\"en-US\" w:eastAsia=\"" + lang + "\"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after=\"120\" w:line=\"288\" w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults>"
                + "<w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/><w:qFormat/></w:style>"
                + "<w:style w:type=\"table\" w:default=\"1\" w:styleId=\"TableNormal\"><w:name w:val=\"Normal Table\"/><w:tblPr><w:tblInd w:w=\"0\" w:type=\"dxa\"/><w:tblCellMar><w:top w:w=\"0\" w:type=\"dxa\"/><w:left w:w=\"108\" w:type=\"dxa\"/><w:bottom w:w=\"0\" w:type=\"dxa\"/><w:right w:w=\"108\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr></w:style>"
                + heading(1, 30, 480, "<w:pBdr><w:bottom w:val=\"single\" w:sz=\"12\" w:space=\"4\" w:color=\"212529\"/></w:pBdr>") + heading(2, 25, 400, "") + heading(3, 21, 240, "") + heading(4, 20, 200, "")
                + style("Title", "Title", "<w:spacing w:before=\"0\" w:after=\"600\"/>", "<w:b/><w:sz w:val=\"48\"/>")
                + style("Label", "Label", "<w:keepNext/><w:spacing w:before=\"160\" w:after=\"40\"/>", "<w:b/><w:color w:val=\"495057\"/><w:sz w:val=\"18\"/>")
                + style("Muted", "Muted", "", "<w:color w:val=\"6C757D\"/><w:sz w:val=\"18\"/>")
                + style("Cell", "Cell", "<w:spacing w:before=\"40\" w:after=\"40\" w:line=\"264\" w:lineRule=\"auto\"/>", "<w:sz w:val=\"18\"/>")
                + style("Code", "Code", "<w:spacing w:before=\"0\" w:after=\"0\" w:line=\"252\" w:lineRule=\"auto\"/>", MONO + "<w:sz w:val=\"16\"/>")
                + "</w:styles>";
    }

    private static String heading(int level, int size, int before, String more) {
        // the order of the elements is fixed by the format: keepNext, borders, spacing, outline level
        return "<w:style w:type=\"paragraph\" w:styleId=\"Heading" + level + "\"><w:name w:val=\"heading " + level + "\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:keepLines/>" + more
                + "<w:spacing w:before=\"" + before + "\" w:after=\"120\"/><w:outlineLvl w:val=\"" + (level - 1) + "\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"" + size + "\"/></w:rPr></w:style>";
    }

    private static String style(String id, String name, String p, String r) {
        return "<w:style w:type=\"paragraph\" w:styleId=\"" + id + "\"><w:name w:val=\"" + name + "\"/><w:basedOn w:val=\"Normal\"/><w:qFormat/><w:pPr>" + p + "</w:pPr><w:rPr>" + r + "</w:rPr></w:style>";
    }

    // ------------------------------------------------------------------ text

    /** Responses hold anything; what XML cannot carry becomes a dot. */
    static String esc(String s) {
        StringBuilder b = new StringBuilder(s.length() + 16);
        s.codePoints().forEach(c -> {
            switch (c) {
                case '&' -> b.append("&amp;");
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '"' -> b.append("&quot;");
                case '\t' -> b.append("    ");
                default -> {
                    if (c < 0x20 || c == 0x7f || c >= 0xD800 && c <= 0xDFFF || c == 0xFFFE || c == 0xFFFF) b.append('·');
                    else b.appendCodePoint(c);
                }
            }
        });
        return b.toString();
    }

    private static String run(String text, String props) {
        StringBuilder b = new StringBuilder();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            b.append("<w:r>").append(props.isEmpty() ? "" : "<w:rPr>" + props + "</w:rPr>").append(i > 0 ? "<w:br/>" : "").append("<w:t xml:space=\"preserve\">").append(esc(lines[i])).append("</w:t></w:r>");
        }
        return b.toString();
    }

    private static String badge(String sev, String label) {
        return run(" " + label + " ", "<w:b/><w:color w:val=\"FFFFFF\"/><w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"" + Inline.colour(sev) + "\"/>");
    }

    private void paragraph(String style, String runs) {
        sb.append("<w:p>").append(style.isEmpty() ? "" : "<w:pPr><w:pStyle w:val=\"" + style + "\"/></w:pPr>").append(runs).append("</w:p>");
    }

    // ------------------------------------------------------------------ blocks

    private void block(JsonNode b) {
        switch (b.path("type").asText()) {
            case "cover" -> {
                sb.append("<w:p><w:pPr><w:pStyle w:val=\"Muted\"/><w:spacing w:before=\"3400\"/></w:pPr>").append(run(b.path("kind").asText(), "")).append("</w:p>");
                paragraph("Title", run(b.path("title").asText(), ""));
                facts(b.path("rows"));
                if (b.hasNonNull("note")) paragraph("Muted", run(b.path("note").asText(), ""));
                sb.append("<w:p><w:r><w:br w:type=\"page\"/></w:r></w:p>");
            }
            case "h" -> {
                String sev = Inline.severity(b), id = b.path("id").asText("");
                String runs = (sev.isEmpty() ? "" : badge(sev, b.path("label").asText(sev)) + run("  ", "")) + run(b.path("text").asText(), "");
                if (id.matches("[A-Za-z][\\w-]*")) {
                    int n = ++bookmarks;
                    runs = "<w:bookmarkStart w:id=\"" + n + "\" w:name=\"" + bookmark(id) + "\"/>" + runs + "<w:bookmarkEnd w:id=\"" + n + "\"/>";
                }
                paragraph("Heading" + Math.max(1, Math.min(4, b.path("level").asInt(1))), runs);
            }
            case "p" -> {
                StringBuilder runs = new StringBuilder();
                boolean formatted = b.path("formatted").asBoolean();
                for (String line : Inline.lines(b.path("text").asText(), formatted)) {
                    if (runs.length() > 0) runs.append("<w:r><w:br/></w:r>");
                    for (Inline.Run r : Inline.runs(line, formatted)) runs.append(run(r.text(), r.bold() ? "<w:b/>" : r.mono() ? MONO : ""));
                }
                paragraph(b.path("muted").asBoolean() ? "Muted" : "", runs.toString());
            }
            case "counts" -> counts(b.path("items"));
            case "kv" -> facts(b.path("rows"));
            case "table" -> table(b);
            case "code" -> code(b);
            default -> { }
        }
    }

    private static String bookmark(String id) {
        return id.replace('-', '_');
    }

    private void open(int... widths) {
        String line = "w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"CED4DA\"/>";
        int sum = 0;
        for (int w : widths) sum += w;
        sb.append("<w:tbl><w:tblPr><w:tblW w:w=\"").append(sum).append("\" w:type=\"dxa\"/><w:tblBorders><w:top ").append(line).append("<w:left ").append(line).append("<w:bottom ").append(line).append("<w:right ").append(line)
                .append("<w:insideH ").append(line).append("<w:insideV ").append(line).append("</w:tblBorders><w:tblLayout w:type=\"fixed\"/></w:tblPr><w:tblGrid>");
        for (int w : widths) sb.append("<w:gridCol w:w=\"").append(w).append("\"/>");
        sb.append("</w:tblGrid>");
    }

    /** Word needs a paragraph after a table. */
    private void close() {
        sb.append("</w:tbl><w:p><w:pPr><w:spacing w:after=\"60\" w:line=\"120\" w:lineRule=\"auto\"/></w:pPr></w:p>");
    }

    private void cell(int width, String fill, String runs) {
        sb.append("<w:tc><w:tcPr><w:tcW w:w=\"").append(width).append("\" w:type=\"dxa\"/>").append(fill == null ? "" : "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"" + fill + "\"/>").append("</w:tcPr>");
        paragraph("Cell", runs);
        sb.append("</w:tc>");
    }

    private static String value(JsonNode c) {
        String text = c.isObject() ? c.path("text").asText() : c.asText(), sev = Inline.severity(c), to = c.path("to").asText("");
        String runs = !sev.isEmpty() ? badge(sev, text) : run(text, (c.path("mono").asBoolean() ? MONO : "") + (to.isEmpty() ? "" : "<w:color w:val=\"1864AB\"/>") + (c.path("mono").asBoolean() ? "<w:sz w:val=\"17\"/>" : ""));
        return to.matches("[A-Za-z][\\w-]*") ? "<w:hyperlink w:anchor=\"" + bookmark(to) + "\">" + runs + "</w:hyperlink>" : runs;
    }

    private void facts(JsonNode rows) {
        int k = 1900;
        open(k, WIDTH - k);
        for (JsonNode r : rows) {
            sb.append("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
            cell(k, "F1F3F5", run(r.path(0).asText(), "<w:b/>"));
            cell(WIDTH - k, null, value(r.path(1)));
            sb.append("</w:tr>");
        }
        close();
    }

    private void table(JsonNode b) {
        int n = b.path("head").size();
        double sum = 0;
        for (JsonNode w : b.path("widths")) sum += w.asDouble();
        int[] widths = new int[n];
        for (int i = 0; i < n; i++) widths[i] = sum > 0 ? (int) (WIDTH * b.path("widths").path(i).asDouble() / sum) : WIDTH / n;
        open(widths);
        sb.append("<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>");
        for (int i = 0; i < n; i++) cell(widths[i], "F1F3F5", run(b.path("head").path(i).asText(), "<w:b/>"));
        sb.append("</w:tr>");
        for (JsonNode r : b.path("rows")) {
            sb.append("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
            for (int i = 0; i < n; i++) cell(widths[i], null, value(r.path(i)));
            sb.append("</w:tr>");
        }
        close();
    }

    private void counts(JsonNode items) {
        if (items.isEmpty()) return;
        int[] widths = new int[items.size()];
        java.util.Arrays.fill(widths, WIDTH / widths.length);
        open(widths);
        sb.append("<w:tr>");
        for (JsonNode c : items) cell(widths[0], Inline.colour(Inline.severity(c)), run(c.path("label").asText(), "<w:b/><w:color w:val=\"FFFFFF\"/>"));
        sb.append("</w:tr><w:tr>");
        for (JsonNode c : items) cell(widths[0], null, run(c.path("n").asText(), "<w:b/><w:sz w:val=\"32\"/>"));
        sb.append("</w:tr>");
        close();
    }

    /** Code goes into a table of one cell: it keeps the frame together across pages and is easy to delete. */
    private void code(JsonNode b) {
        if (b.hasNonNull("label")) paragraph("Label", run(b.path("label").asText(), ""));
        open(WIDTH);
        sb.append("<w:tr><w:tc><w:tcPr><w:tcW w:w=\"").append(WIDTH).append("\" w:type=\"dxa\"/><w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"F8F9FA\"/><w:tcMar><w:top w:w=\"90\" w:type=\"dxa\"/><w:bottom w:w=\"90\" w:type=\"dxa\"/></w:tcMar></w:tcPr>");
        if (b.path("rows").isArray() && !b.path("rows").isEmpty()) {
            int last = -1;
            for (JsonNode r : b.path("rows")) {
                if (last >= 0 && r.path("i").asInt() > last + 1) paragraph("Code", run("   ⋯", "<w:color w:val=\"868E96\"/>"));
                last = r.path("i").asInt();
                StringBuilder runs = new StringBuilder(run(String.format("%4d  ", r.path("n").asInt()), "<w:color w:val=\"868E96\"/>"));
                for (JsonNode p : r.path("p")) runs.append(run(p.path("t").asText(), p.path("main").asBoolean() ? "<w:b/><w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"" + Inline.tint(Inline.severity(p.has("sev") ? p : b)) + "\"/>" : ""));
                paragraph("Code", runs.toString());
            }
        } else {
            for (String line : List.of(b.path("text").asText().split("\n", -1))) paragraph("Code", run(line, ""));
        }
        sb.append("</w:tc></w:tr>");
        close();
    }
}
