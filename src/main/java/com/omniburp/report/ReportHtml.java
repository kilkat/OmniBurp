package com.omniburp.report;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

/**
 * A report as one HTML file that needs nothing else, also laid out for printing to PDF. Much of the content comes from the tested
 * servers, so everything is escaped and the file forbids scripts and any connection.
 */
public final class ReportHtml {
    private final StringBuilder sb = new StringBuilder(64 * 1024);

    private ReportHtml() {}

    public static String render(JsonNode doc) {
        return new ReportHtml().document(doc);
    }

    private static String esc(String s) {
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> b.append("&amp;");
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '"' -> b.append("&quot;");
                case '\'' -> b.append("&#39;");
                default -> b.append(c < 0x20 && c != '\n' && c != '\t' || c == 0x7f ? '·' : c);
            }
        }
        return b.toString();
    }

    private static String css() {
        try (InputStream in = ReportHtml.class.getResourceAsStream("/report/report.css")) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private String document(JsonNode d) {
        String lang = d.path("lang").asText("en").equals("ko") ? "ko" : "en";
        sb.append("<!DOCTYPE html>\n<html lang=\"").append(lang).append("\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n<title>").append(esc(d.path("title").asText())).append("</title>\n<style>\n").append(css())
                .append("</style>\n</head>\n<body>\n<main>\n");
        for (JsonNode b : d.path("blocks")) block(b);
        return sb.append("</main>\n</body>\n</html>\n").toString();
    }

    private void block(JsonNode b) {
        switch (b.path("type").asText()) {
            case "cover" -> {
                sb.append("<header class=\"cover\"><p class=\"kind\">").append(esc(b.path("kind").asText())).append("</p><h1>").append(esc(b.path("title").asText())).append("</h1>");
                facts(b.path("rows"));
                if (b.hasNonNull("note")) sb.append("<p class=\"note\">").append(esc(b.path("note").asText())).append("</p>");
                sb.append("</header>\n");
            }
            case "h" -> {
                int level = Math.max(1, Math.min(4, b.path("level").asInt(1))) + 1;
                String sev = Inline.severity(b);
                sb.append("<h").append(level).append(id(b)).append(level == 3 && !sev.isEmpty() ? " class=\"finding\"" : "").append('>');
                if (!sev.isEmpty()) sb.append("<span class=\"sev ").append(sev).append("\">").append(esc(b.path("label").asText(sev))).append("</span> ");
                sb.append(esc(b.path("text").asText())).append("</h").append(level).append(">\n");
            }
            case "p" -> {
                sb.append("<p").append(b.path("muted").asBoolean() ? " class=\"muted\"" : "").append('>');
                boolean first = true;
                for (String line : Inline.lines(b.path("text").asText(), b.path("formatted").asBoolean())) {
                    if (!first) sb.append("<br>");
                    first = false;
                    for (Inline.Run r : Inline.runs(line, b.path("formatted").asBoolean())) {
                        sb.append(r.bold() ? "<b>" : r.mono() ? "<code>" : "").append(esc(r.text())).append(r.bold() ? "</b>" : r.mono() ? "</code>" : "");
                    }
                }
                sb.append("</p>\n");
            }
            case "counts" -> {
                sb.append("<div class=\"counts\">");
                for (JsonNode c : b.path("items")) {
                    sb.append("<div class=\"").append(Inline.severity(c)).append(c.path("n").asInt() == 0 ? " none" : "").append("\"><b>").append(c.path("n").asInt()).append("</b><span>").append(esc(c.path("label").asText())).append("</span></div>");
                }
                sb.append("</div>\n");
            }
            case "kv" -> facts(b.path("rows"));
            case "table" -> table(b);
            case "code" -> code(b);
            default -> { }
        }
    }

    private static String id(JsonNode b) {
        String id = b.path("id").asText("");
        return id.matches("[A-Za-z][\\w-]*") ? " id=\"" + id + "\"" : "";
    }

    private void facts(JsonNode rows) {
        sb.append("<table class=\"kv\"><tbody>");
        for (JsonNode r : rows) {
            sb.append("<tr><th scope=\"row\">").append(esc(r.path(0).asText())).append("</th>");
            cell(r.path(1));
            sb.append("</tr>");
        }
        sb.append("</tbody></table>\n");
    }

    private void table(JsonNode b) {
        double sum = 0;
        for (JsonNode w : b.path("widths")) sum += w.asDouble();
        sb.append("<table><colgroup>");
        for (JsonNode w : b.path("widths")) sb.append("<col style=\"width:").append(Math.round(1000 * w.asDouble() / sum) / 10.0).append("%\">");
        sb.append("</colgroup><thead><tr>");
        for (JsonNode h : b.path("head")) sb.append("<th scope=\"col\">").append(esc(h.asText())).append("</th>");
        sb.append("</tr></thead><tbody>");
        for (JsonNode r : b.path("rows")) {
            sb.append("<tr>");
            for (JsonNode c : r) cell(c);
            sb.append("</tr>");
        }
        sb.append("</tbody></table>\n");
    }

    private void cell(JsonNode c) {
        String text = esc(c.isObject() ? c.path("text").asText() : c.asText()).replace("\n", "<br>"), sev = Inline.severity(c), to = c.path("to").asText("");
        sb.append(c.path("mono").asBoolean() ? "<td class=\"mono\">" : "<td>");
        if (!sev.isEmpty()) text = "<span class=\"sev " + sev + "\">" + text + "</span>";
        if (to.matches("[A-Za-z][\\w-]*")) text = "<a href=\"#" + to + "\">" + text + "</a>";
        sb.append(text).append("</td>");
    }

    private void code(JsonNode b) {
        if (b.hasNonNull("label")) sb.append("<p class=\"label\">").append(esc(b.path("label").asText())).append("</p>\n");
        if (!b.path("rows").isArray()) {
            sb.append("<pre>").append(esc(b.path("text").asText())).append("</pre>\n");
            return;
        }
        sb.append("<div class=\"code\">");
        int last = -1;
        for (JsonNode r : b.path("rows")) {
            if (last >= 0 && r.path("i").asInt() > last + 1) sb.append("<div class=\"gap\">⋯</div>");
            last = r.path("i").asInt();
            boolean hit = false;
            StringBuilder line = new StringBuilder();
            for (JsonNode p : r.path("p")) {
                String t = esc(p.path("t").asText());
                if (p.path("main").asBoolean()) {
                    hit = true;
                    line.append("<mark class=\"").append(Inline.severity(p.has("sev") ? p : b)).append("\">").append(t).append("</mark>");
                } else {
                    line.append(t);
                }
            }
            sb.append("<div class=\"row").append(hit ? " hit " + Inline.severity(b) : "").append("\"><span>").append(r.path("n").asInt()).append("</span><code>").append(line.length() == 0 ? " " : line).append("</code></div>");
        }
        sb.append("</div>\n");
    }
}
