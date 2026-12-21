package com.omniburp.fuzz;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Match/filter rules with ffuf semantics. Filters are handed to ffuf ({@code -fc/-fs/-fr}) so
 * filtered responses never leave ffuf; matchers are evaluated here so that "Show all" can still
 * display unmatched responses (ffuf itself runs with {@code -mc all}).
 */
public class MatchRules {
    public static final String FFUF_DEFAULT_MC = "200-299,301,302,307,401,403,405,500";

    public String matchStatus = "";
    public String matchSize = "";
    public String matchRegex = "";
    public String filterStatus = "";
    public String filterSize = "";
    public String filterRegex = "";
    public boolean autoCalibrate;

    public List<String> ffufArgs() {
        List<String> a = new ArrayList<>();
        a.add("-mc");
        a.add("all");
        if (!blank(filterStatus)) {
            validateRanges(filterStatus);
            a.add("-fc");
            a.add(filterStatus.trim());
        }
        if (!blank(filterSize)) {
            validateRanges(filterSize);
            a.add("-fs");
            a.add(filterSize.trim());
        }
        if (!blank(filterRegex)) {
            Pattern.compile(filterRegex);
            a.add("-fr");
            a.add(filterRegex);
        }
        if (autoCalibrate) a.add("-ac");
        return a;
    }

    public void validate() {
        if (!blank(matchStatus)) validateRanges(matchStatus);
        if (!blank(matchSize)) validateRanges(matchSize);
        if (!blank(matchRegex)) Pattern.compile(matchRegex);
        ffufArgs();
    }

    /** True when the response is "valid" per the matchers (any matcher hits; default ffuf -mc). */
    public boolean matches(int status, long size, Supplier<String> body) {
        boolean any = false;
        if (!blank(matchStatus)) {
            any = true;
            if (inRanges(matchStatus, status)) return true;
        }
        if (!blank(matchSize)) {
            any = true;
            if (inRanges(matchSize, size)) return true;
        }
        if (!blank(matchRegex)) {
            any = true;
            String b = body.get();
            if (b != null && Pattern.compile(matchRegex).matcher(b).find()) return true;
        }
        if (!any) return inRanges(FFUF_DEFAULT_MC, status);
        return false;
    }

    public boolean needsBody() {
        return !blank(matchRegex);
    }

    static boolean inRanges(String spec, long v) {
        if (spec.trim().equalsIgnoreCase("all")) return true;
        for (String part : spec.split(",")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int dash = p.indexOf('-', 1);
            if (dash > 0) {
                long a = Long.parseLong(p.substring(0, dash).trim());
                long b = Long.parseLong(p.substring(dash + 1).trim());
                if (v >= a && v <= b) return true;
            } else if (Long.parseLong(p) == v) {
                return true;
            }
        }
        return false;
    }

    static void validateRanges(String spec) {
        try {
            inRanges(spec, 0);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid list/range: " + spec);
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
