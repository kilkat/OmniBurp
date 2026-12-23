package com.omniburp.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.scan.Finding;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What the HTML and the Word version of a report have in common. */
final class Inline {
    /** The little formatting AI models put into plain texts. */
    private static final Pattern MARKS = Pattern.compile("\\*\\*(?=\\S)([^*\\n]+?)\\*\\*|`([^`\\n]+)`");

    record Run(String text, boolean bold, boolean mono) {}

    private Inline() {}

    static List<Run> runs(String s, boolean formatted) {
        if (!formatted) return List.of(new Run(s, false, false));
        List<Run> out = new ArrayList<>();
        Matcher m = MARKS.matcher(s);
        int at = 0;
        while (m.find()) {
            if (m.start() > at) out.add(new Run(s.substring(at, m.start()), false, false));
            out.add(m.group(1) != null ? new Run(m.group(1), true, false) : new Run(m.group(2), false, true));
            at = m.end();
        }
        if (at < s.length()) out.add(new Run(s.substring(at), false, false));
        return out;
    }

    /** Lines of a text; list markers become bullets, headings lose their hashes. */
    static List<String> lines(String s, boolean formatted) {
        List<String> out = new ArrayList<>();
        for (String l : s.strip().split("\\R")) out.add(formatted ? l.replaceFirst("^\\s*[-*]\\s+", "• ").replaceFirst("^#{1,6}\\s+", "") : l);
        return out;
    }

    /** A severity as written into class names and colour lookups; empty for anything else. */
    static String severity(JsonNode n) {
        String s = n.path("sev").asText("");
        return Finding.SEVERITIES.contains(s) ? s : "";
    }

    static String colour(String severity) {
        return switch (severity) {
            case "critical" -> "6741D9";
            case "high" -> "E03131";
            case "medium" -> "E8590C";
            case "low" -> "1971C2";
            default -> "868E96";
        };
    }

    /** The background of a highlighted piece of code. */
    static String tint(String severity) {
        return switch (severity) {
            case "critical" -> "D9CCFF";
            case "high" -> "FFC9C9";
            case "medium" -> "FFE0B8";
            case "low" -> "C5E1FF";
            default -> "DEE2E6";
        };
    }
}
