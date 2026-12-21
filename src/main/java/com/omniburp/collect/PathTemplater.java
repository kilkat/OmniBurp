package com.omniburp.collect;

import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Turns concrete paths into templates by recognising variable segments:
 * {@code /users/1001/orders/7f3c...} becomes {@code /users/{userId}/orders/{orderId}}.
 */
public final class PathTemplater {
    private static final Pattern VERSION = Pattern.compile("(?i)^v\\d+(\\.\\d+)?$");
    private static final Pattern TOKENISH = Pattern.compile("^[A-Za-z0-9_\\-=~.]+$");

    private PathTemplater() {}

    /** A variable segment found in a concrete path. */
    public record PathVar(int index, String name, String value) {}

    /** Template plus the variables extracted from the concrete path. */
    public record Result(String template, List<PathVar> vars) {}

    public static Result template(String path) {
        if (path == null || path.isEmpty()) return new Result("/", List.of());
        String[] segs = path.split("/", -1);
        List<String> out = new ArrayList<>();
        List<PathVar> vars = new ArrayList<>();
        Set<String> used = new HashSet<>();
        for (int i = 0; i < segs.length; i++) {
            String s = segs[i];
            if (i == 0 && s.isEmpty()) {
                out.add("");
                continue;
            }
            String decoded = com.omniburp.net.RawRequest.decode(s);
            if (isVariable(decoded)) {
                String prev = previousLiteral(segs, i);
                String base = prev == null ? "id" : Text.camel(Text.singular(prev)) + suffix(decoded);
                if (base.isEmpty()) base = "id";
                String name = base;
                int n = 2;
                while (!used.add(name)) name = base + n++;
                out.add("{" + name + "}");
                vars.add(new PathVar(i, name, decoded));
            } else {
                out.add(s);
            }
        }
        String t = String.join("/", out);
        if (t.isEmpty()) t = "/";
        return new Result(t, vars);
    }

    private static String suffix(String value) {
        if (Text.isEmail(value)) return "Email";
        if (Text.isDate(value)) return "Date";
        return "Id";
    }

    private static String previousLiteral(String[] segs, int i) {
        if (i - 1 < 1) return null;
        String p = segs[i - 1];
        if (p.isEmpty() || isVariable(p) || VERSION.matcher(p).matches() || p.equalsIgnoreCase("api")) return null;
        return p;
    }

    public static boolean isVariable(String s) {
        if (s == null || s.isEmpty()) return false;
        if (VERSION.matcher(s).matches()) return false;
        if (Text.isInteger(s)) return true;
        if (Text.isUuid(s)) return true;
        if (Text.isHexId(s)) return true;
        if (Text.isEmail(s)) return true;
        if (Text.isDate(s)) return true;
        if (s.length() >= 20 && TOKENISH.matcher(s).matches()) return true; // tokens / base64url ids
        if (s.length() >= 8 && TOKENISH.matcher(s).matches()) {
            int digits = 0, letters = 0;
            for (char c : s.toCharArray()) {
                if (Character.isDigit(c)) digits++;
                else if (Character.isLetter(c)) letters++;
            }
            // mixed alphanumerics with a meaningful share of digits look like ids, not words
            return digits >= 3 && letters >= 1 && !s.contains(".");
        }
        return false;
    }

    /** True when a template segment is a placeholder. */
    public static boolean isPlaceholder(String seg) {
        return seg.startsWith("{") && seg.endsWith("}");
    }
}
