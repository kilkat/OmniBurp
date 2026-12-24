package com.omniburp.ai;

import com.omniburp.code.AuditStore;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Header;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Finding;
import com.omniburp.util.Text;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Turns findings into Markdown that can be pasted into a bug bounty report. Credentials are replaced by placeholders. */
public final class ReportWriter {
    /** Weakness by words in the check id or the title; the first match wins. */
    private static final Map<String, String> CWE = new LinkedHashMap<>();

    static {
        CWE.put("sql", "CWE-89");
        CWE.put("command injection|remote code|rce", "CWE-78");
        CWE.put("template injection|ssti", "CWE-1336");
        CWE.put("server-side request|ssrf", "CWE-918");
        CWE.put("external entity|xxe", "CWE-611");
        CWE.put("deserial|ysoserial", "CWE-502");
        CWE.put("prototype pollution|proto-pollution", "CWE-1321");
        CWE.put("cors", "CWE-942");
        CWE.put("race", "CWE-362");
        CWE.put("bypass", "CWE-863");
        CWE.put("idor|object reference|other users?|broken access|authorization", "CWE-639");
        CWE.put("jwt|token signature", "CWE-347");
        CWE.put("cross-site scripting|xss", "CWE-79");
        CWE.put("redirect", "CWE-601");
        CWE.put("traversal|file inclusion", "CWE-22");
        CWE.put("jndi|log4", "CWE-917");
        CWE.put("secret|credential|api key", "CWE-798");
    }

    private final boolean ko;

    public ReportWriter(String lang) {
        this.ko = "ko".equals(lang);
    }

    private String t(String en, String kr) {
        return ko ? kr : en;
    }

    /** The weakness a finding names, or the one its title suggests; empty when neither does. */
    public static String cwe(Finding f) {
        String given = f.extra == null ? "" : f.extra.path("cwe").asText("");
        if (!given.isBlank()) return given;
        String s = (f.check + " " + f.title).toLowerCase(java.util.Locale.ROOT);
        for (var e : CWE.entrySet()) if (s.matches("(?s).*\\b(" + e.getKey() + ").*")) return e.getValue();
        return "";
    }

    private static void block(StringBuilder sb, String lang, String text) {
        String fence = text.contains("```") ? "~~~~" : "```";
        sb.append(fence).append(lang).append('\n').append(text.replace("\r\n", "\n").stripTrailing()).append('\n').append(fence).append("\n\n");
    }

    /** A command for a POSIX shell that repeats the request. */
    static String curl(String url, String raw) {
        RawRequest r = RawRequest.parse(raw);
        String origin = url.replaceFirst("^(\\w+://[^/?#]+).*", "$1").replaceFirst("^ws", "http");
        StringBuilder sb = new StringBuilder("curl -i --path-as-is -X ").append(r.method).append(' ').append(quote(origin + r.target));
        for (Header h : r.headers) {
            if (h.name.equalsIgnoreCase("Host") && !h.value.equalsIgnoreCase(origin.replaceFirst("^\\w+://", ""))) sb.append(" \\\n  -H ").append(quote("Host: " + h.value));
            if (h.name.matches("(?i)host|content-length|connection|accept-encoding|" + ApiRepository.TOOL_HEADER)) continue;
            sb.append(" \\\n  -H ").append(quote(h.name + ": " + h.value));
        }
        if (!Text.blank(r.body)) sb.append(" \\\n  --data-binary ").append(quote(r.body));
        return sb.toString();
    }

    private static String quote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private void section(StringBuilder sb, String title, String text) {
        if (!Text.blank(text)) sb.append("## ").append(title).append("\n\n").append(text.trim()).append("\n\n");
    }

    public String finding(Finding f) {
        Redactor mask = new Redactor(true);
        String host = f.url == null ? "" : f.url.replaceFirst("^(\\w+://[^/?#]+).*", "$1");
        String req = f.request == null ? null : mask.message(host, f.request.replaceAll("(?im)^" + ApiRepository.TOOL_HEADER + ":.*\\r?\\n", "")), resp = f.response == null ? null : mask.message(host, f.response);
        StringBuilder sb = new StringBuilder("# ").append(f.title).append("\n\n");
        row(sb, t("Severity", "심각도"), f.severity + " (" + t("confidence", "확신도") + ": " + f.confidence + ")");
        row(sb, t("Weakness", "취약점 유형"), cwe(f));
        row(sb, "URL", f.url == null ? "" : "`" + (f.method == null ? "" : f.method + " ") + mask.text(host, f.url) + "`");
        row(sb, t("Location", "위치"), Text.blank(f.location) ? "" : "`" + f.location + "`");
        row(sb, t("Found by", "탐지 도구"), f.checkName);
        sb.append('\n');
        section(sb, t("Description", "설명"), mask.text(host, f.detail));
        section(sb, t("Impact", "영향"), f.extra == null || f.extra.path("impact").asText("").isBlank() ? t("_Describe what an attacker gains in this application._", "_이 애플리케이션에서 공격자가 무엇을 얻는지 적으세요._") : f.extra.path("impact").asText());
        sb.append("## ").append(t("Steps to reproduce", "재현 절차")).append("\n\n");
        if (req != null) {
            sb.append(t("1. Send this request. Replace the `<secret-N>` placeholders with the session of your own test account.", "1. 아래 요청을 보냅니다. `<secret-N>`은 본인 테스트 계정의 세션 값으로 바꾸세요.")).append("\n\n");
            block(sb, "http", Text.truncate(req, 12_000));
            if (!f.url.startsWith("ws") && !req.matches("(?is).*^upgrade:\\s*websocket.*")) {
                sb.append(t("   The same with curl:", "   curl로 보내려면:")).append("\n\n");
                block(sb, "sh", Text.truncate(curl(f.url, req), 12_000));
            }
            sb.append(t("2. Compare the response with the evidence below.", "2. 응답을 아래 증거와 비교합니다.")).append("\n\n");
        } else {
            sb.append(t("_This was read in the code and has not been proven with a request._", "_코드에서 확인한 내용이며, 실제 요청으로 입증되지는 않았습니다._")).append("\n\n");
            if (f.extra != null && f.extra.path("test_example").isObject()) example(sb, f.extra.path("test_example"));
        }
        if (!Text.blank(f.payload)) {
            sb.append(t("Payload:", "페이로드:")).append("\n\n");
            block(sb, "", mask.text(host, f.payload));
        }
        if (!Text.blank(f.evidence)) {
            sb.append("## ").append(t("Evidence", "증거")).append("\n\n");
            block(sb, "", mask.text(host, f.evidence));
        }
        if (resp != null) {
            sb.append(t("Response:", "응답:")).append("\n\n");
            block(sb, "http", Text.truncate(resp, 6000));
        }
        if (f.extra != null && f.extra.hasNonNull("code")) {
            sb.append("## ").append(t("Code", "코드")).append("\n\n`").append(f.extra.path("code_file").asText()).append(':').append(f.extra.path("code_line").asInt()).append("`\n\n");
            block(sb, "", f.extra.path("code").asText());
        }
        section(sb, t("Remediation", "조치 방안"), f.remediation);
        return sb.toString();
    }

    /** How to test what was only read in the code, see {@link TestExamples#masked}. */
    private void example(StringBuilder sb, com.fasterxml.jackson.databind.JsonNode x) {
        sb.append(t("Example of a test:", "테스트 예시:")).append("\n\n");
        int n = 0;
        for (var r : x.path("requests")) {
            String label = r.path("label").asText("");
            sb.append(++n).append(". ").append(label.isEmpty() ? r.has("message") ? t("Send this WebSocket message", "이 WebSocket 메시지를 보냅니다") : t("Send this request", "이 요청을 보냅니다") : label).append("\n\n");
            if (r.has("message")) {
                block(sb, "", r.path("url").asText() + "\n\n" + r.path("message").asText());
                continue;
            }
            block(sb, "http", Text.truncate(r.path("raw").asText(), 8000));
            block(sb, "sh", Text.truncate(r.path("curl").asText(), 8000));
        }
        if (x.hasNonNull("url")) {
            sb.append(t("Open this address in a browser:", "브라우저에서 이 주소를 엽니다:")).append("\n\n");
            block(sb, "", x.path("url").asText());
        }
        if (x.hasNonNull("html")) {
            sb.append(t("Save this page, host it on another site and open it in the browser that is signed in:", "이 페이지를 저장해 다른 사이트에 올린 뒤, 로그인된 브라우저에서 엽니다:")).append("\n\n");
            block(sb, "html", x.path("html").asText());
        }
        if (!x.path("expected").asText("").isBlank()) sb.append("**").append(t("What to expect", "판정 기준")).append(":** ").append(x.path("expected").asText().trim()).append("\n\n");
    }

    private static void row(StringBuilder sb, String k, String v) {
        if (!Text.blank(v)) sb.append("- **").append(k).append(":** ").append(v).append('\n');
    }

    /** A saved code audit issue; {@code example} is its test with credentials hidden, or null. */
    public String issue(AuditStore.Issue i, String url, com.fasterxml.jackson.databind.node.ObjectNode example) {
        Finding f = Finding.of(i.severity, i.title).confidence(i.status.equals("verified") ? "firm" : i.confidence).at(i.route.isEmpty() ? i.file + ":" + i.line : i.route, i.payload)
                .detail(i.detail + (i.flow.isEmpty() ? "" : "\n\n**" + t("Data flow", "데이터 흐름") + ":** " + i.flow) + (i.test.isEmpty() ? "" : "\n\n**" + t("How to check", "확인 방법") + ":** " + i.test) + (i.note.isEmpty() ? "" : "\n\n" + i.note))
                .remediation(i.remediation).extra("impact", i.impact).extra("cwe", i.cwe).extra("code", i.code).extra("code_file", i.file);
        f.extra.put("code_line", i.line);
        if (example != null) f.extra.set("test_example", example);
        f.url = url != null ? url : i.file;
        f.checkName = t("AI code audit", "AI 코드 오딧") + " · " + i.model;
        f.request = i.request;
        f.response = i.response;
        return finding(f);
    }

    public String all(String title, String summary, List<String> reports) {
        StringBuilder sb = new StringBuilder("# ").append(title).append("\n\n");
        if (!Text.blank(summary)) sb.append(new Redactor(true).text("", summary).trim()).append("\n\n");
        sb.append(t("Findings: ", "발견 항목: ")).append(reports.size()).append("\n\n");
        // one level down, headings inside code blocks excepted
        for (String r : reports) {
            sb.append("---\n\n");
            boolean code = false;
            for (String line : r.split("\n", -1)) {
                if (line.startsWith("```") || line.startsWith("~~~~")) code = !code;
                sb.append(!code && line.startsWith("#") ? "#" + line : line).append('\n');
            }
        }
        return sb.toString();
    }
}
