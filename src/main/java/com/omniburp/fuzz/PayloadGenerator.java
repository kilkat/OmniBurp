package com.omniburp.fuzz;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * Produces payload lists from a {@link PayloadSpec}.
 *
 * <p>Expression language (one expression per line, results concatenated):
 * <ul>
 *   <li>{@code range(1,100)} / {@code range(0,1000,10)} – inclusive integer range</li>
 *   <li>{@code list(a,b,"c,d")} – literal values</li>
 *   <li>{@code format("user%03d", range(1,50))} – printf-style formatting of another expression</li>
 *   <li>{@code wordlist(ids)} – a bundled wordlist</li>
 *   <li>any other line – used verbatim</li>
 * </ul>
 */
public final class PayloadGenerator {
    public static final int MAX_PAYLOADS = 100_000;

    private PayloadGenerator() {}

    public static List<String> generate(PayloadSpec spec) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        String type = spec.type == null ? "DICTIONARY" : spec.type.toUpperCase(Locale.ROOT);
        switch (type) {
            case "DICTIONARY" -> {
                if (spec.wordlists != null) for (String w : spec.wordlists) addAll(out, Wordlists.load(w));
                if (spec.custom != null) for (String l : spec.custom.split("\\r?\\n")) if (!l.isEmpty()) add(out, l);
            }
            case "BRUTE" -> brute(spec, out);
            case "EXPRESSION" -> {
                if (spec.expression != null) {
                    for (String line : spec.expression.split("\\r?\\n")) {
                        String l = line.trim();
                        if (l.isEmpty() || l.startsWith("#")) continue;
                        addAll(out, eval(l));
                    }
                }
            }
            case "SMART" -> throw new IllegalArgumentException("Smart payloads depend on the insertion point; preview them on a target");
            default -> throw new IllegalArgumentException("Unknown payload type: " + spec.type);
        }
        if (out.isEmpty()) throw new IllegalArgumentException("Payload list is empty");
        return new ArrayList<>(out);
    }

    private static void add(LinkedHashSet<String> out, String v) {
        if (out.size() >= MAX_PAYLOADS) throw new IllegalArgumentException("More than " + MAX_PAYLOADS + " payloads");
        out.add(v);
    }

    private static void addAll(LinkedHashSet<String> out, List<String> vs) {
        for (String v : vs) add(out, v);
    }

    private static void brute(PayloadSpec spec, LinkedHashSet<String> out) {
        String cs = spec.charset == null || spec.charset.isEmpty() ? "0123456789" : spec.charset;
        StringBuilder uniq = new StringBuilder();
        for (char c : cs.toCharArray()) if (uniq.indexOf(String.valueOf(c)) < 0) uniq.append(c);
        char[] chars = uniq.toString().toCharArray();
        int min = Math.max(1, spec.minLength);
        int max = Math.max(min, spec.maxLength);
        double total = 0;
        for (int len = min; len <= max; len++) total += Math.pow(chars.length, len);
        if (total > MAX_PAYLOADS) {
            throw new IllegalArgumentException(String.format("Brute force would generate %.0f payloads (max %d); reduce length or charset", total, MAX_PAYLOADS));
        }
        for (int len = min; len <= max; len++) {
            int[] idx = new int[len];
            while (true) {
                StringBuilder sb = new StringBuilder(len);
                for (int i : idx) sb.append(chars[i]);
                add(out, sb.toString());
                int p = len - 1;
                while (p >= 0 && ++idx[p] == chars.length) {
                    idx[p] = 0;
                    p--;
                }
                if (p < 0) break;
            }
        }
    }

    /** Evaluates one expression. */
    public static List<String> eval(String expr) {
        String e = expr.trim();
        int open = e.indexOf('(');
        if (open > 0 && e.endsWith(")") && e.substring(0, open).matches("[a-zA-Z]+")) {
            String fn = e.substring(0, open).toLowerCase(Locale.ROOT);
            List<String> args = splitArgs(e.substring(open + 1, e.length() - 1));
            switch (fn) {
                case "range": {
                    if (args.size() < 2 || args.size() > 3) throw new IllegalArgumentException("range(start,end[,step])");
                    long a = Long.parseLong(args.get(0).trim());
                    long b = Long.parseLong(args.get(1).trim());
                    long step = args.size() == 3 ? Long.parseLong(args.get(2).trim()) : 1;
                    if (step == 0) throw new IllegalArgumentException("range step must not be 0");
                    if (a > b && step > 0) step = -step;
                    long count = Math.abs((b - a) / step) + 1;
                    if (count > MAX_PAYLOADS) throw new IllegalArgumentException("range too large (" + count + ")");
                    List<String> out = new ArrayList<>();
                    for (long v = a; step > 0 ? v <= b : v >= b; v += step) out.add(Long.toString(v));
                    return out;
                }
                case "list": {
                    List<String> out = new ArrayList<>();
                    for (String a : args) out.add(unquote(a.trim()));
                    return out;
                }
                case "format": {
                    if (args.size() != 2) throw new IllegalArgumentException("format(\"fmt\", expr)");
                    String fmt = unquote(args.get(0).trim());
                    List<String> out = new ArrayList<>();
                    for (String v : eval(args.get(1))) {
                        Object arg = v;
                        try {
                            arg = Long.parseLong(v);
                        } catch (NumberFormatException ignored) {
                            // keep as string
                        }
                        try {
                            out.add(String.format(fmt, arg));
                        } catch (java.util.IllegalFormatException ex) {
                            out.add(String.format(fmt.replaceAll("%[-#+ 0,(]*\\d*[dxXo]", "%s"), v));
                        }
                    }
                    return out;
                }
                case "wordlist":
                    return Wordlists.load(unquote(args.get(0).trim()));
                default:
                    break;
            }
        }
        return List.of(unquote(e));
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    /** Splits on commas at nesting depth 0, outside quotes. */
    static List<String> splitArgs(String s) {
        List<String> out = new ArrayList<>();
        int depth = 0;
        char quote = 0;
        StringBuilder cur = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (quote != 0) {
                if (c == quote) quote = 0;
                cur.append(c);
            } else if (c == '"' || c == '\'') {
                quote = c;
                cur.append(c);
            } else if (c == '(') {
                depth++;
                cur.append(c);
            } else if (c == ')') {
                depth--;
                cur.append(c);
            } else if (c == ',' && depth == 0) {
                out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0 || !out.isEmpty()) out.add(cur.toString());
        return out;
    }
}
