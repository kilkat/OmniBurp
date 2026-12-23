package com.omniburp.code;

import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cuts code into units that can be audited one at a time: a function, a class, a bundled module, or a few small neighbours. The
 * units of a file cover it completely, so a finished audit has read everything. Works on minified code, where a file is one line.
 */
public final class CodeUnits {
    private static final int TARGET = 5000;
    private static final int MAX = 9000;
    private static final Set<String> KEYWORDS = Set.of("if", "for", "while", "switch", "catch", "return", "function", "else", "do", "try", "with", "new", "typeof", "synchronized", "using", "lock", "foreach", "async", "await", "super", "this");
    private static final Pattern NAME = Pattern.compile("\\b(?:function\\*?|class|interface|def|func|fun|module)\\s+([A-Za-z_$][\\w$]*)|\\b([A-Za-z_$][\\w$]*)\\s*[:=]\\s*(?:async\\s*)?(?:function\\b|\\([^()]{0,200}\\)\\s*=>|[\\w$]+\\s*=>)"
            + "|\\b([A-Za-z_$][\\w$]*)\\s*\\([^(){};]{0,300}\\)\\s*(?:throws [\\w., ]+)?\\{");
    private static final Pattern LINE_UNIT = Pattern.compile("(?m)^[ \\t]{0,4}(?:@|(?:async\\s+)?def\\b|class\\b|module\\b)");
    /** Text that only appears in well-known libraries, to recognise them inside an application's bundle. */
    private static final Pattern LIBRARY = Pattern.compile("Minified React error|__SECRET_INTERNALS_DO_NOT_USE|react\\.dev/errors|reactjs\\.org/docs/error-decoder|jQuery JavaScript Library|jQuery requires a window|jquery\\.org/license|lodash\\.com|__lodash_|core-js_shared__|"
            + "regeneratorRuntime|__v_isReactive|__v_skip|@vue/reactivity|Zone\\.__load_patch|angular\\.dev/license|_Symbol\\$observable|Symbol\\.observable|AxiosError|momentjs\\.com|bootstrap v\\d|getbootstrap\\.com|popper\\.js\\.org|\\* @license|/\\*![^*]{0,200}(?:MIT|Apache|BSD|ISC) ?[Ll]icen");

    /**
     * @param id     hash of the unit's text, so that unchanged code keeps its audit wherever it moves
     * @param outer  what the unit is nested in, e.g. the class header
     * @param skip   why it needs no audit: library, data or minified (the original was recovered); null otherwise
     */
    public record Unit(String id, String fileId, String file, String origin, String lang, String name, int from, int to, int line, int column, int endLine, String outer, String skip) {
        public int size() {
            return to - from;
        }
    }

    private CodeUnits() {}

    /** Units of all visible files, those with the most promising leads first. */
    public static List<Unit> of(CodeBase code, Predicate<CodeFile> visible) {
        List<CodeFile> files = code.files(visible);
        Set<String> mapped = new HashSet<>();
        for (CodeFile f : files) if (f.source == CodeFile.Source.MAP) mapped.add(f.name.replaceFirst(" → .*", "").replaceFirst("[?#].*", "").replaceFirst("\\.map$", ""));
        List<Unit> out = new ArrayList<>();
        Map<String, Integer> weight = new HashMap<>();
        Set<String> seen = new HashSet<>();
        for (CodeFile f : files) {
            if (f.library || f.lang.equals("config")) continue;
            boolean original = mapped.contains(f.name.replaceFirst("[?#].*", ""));
            Map<Unit, Integer> w = weigh(f);
            for (Unit u : f.units()) {
                if (!seen.add(u.origin() + u.id())) continue;
                Unit x = original && u.skip == null ? new Unit(u.id, u.fileId, u.file, u.origin, u.lang, u.name, u.from, u.to, u.line, u.column, u.endLine, u.outer, "minified") : u;
                weight.put(x.origin + x.id, w.getOrDefault(u, 0));
                out.add(x);
            }
        }
        out.sort(java.util.Comparator.comparingInt((Unit u) -> -weight.get(u.origin + u.id)));
        return out;
    }

    private static Map<Unit, Integer> weigh(CodeFile f) {
        Map<Unit, Integer> w = new HashMap<>();
        for (CodeHit h : f.allHits()) {
            Unit u = at(f, f.offset(h.line(), h.column()));
            if (u == null) continue;
            int n = switch (h.type()) {
                case "sast" -> h.severity().equals("high") ? 12 : 6;
                case "message", "danger" -> 6;
                case "sink" -> h.severity().equals("medium") ? 8 : 3;
                case "access", "secret" -> 4;
                case "route" -> 2;
                default -> 0;
            };
            w.merge(u, n, Integer::sum);
        }
        return w;
    }

    public static Unit find(CodeFile f, String id) {
        return f.units().stream().filter(u -> u.id.equals(id)).findFirst().orElse(null);
    }

    static Unit at(CodeFile f, int offset) {
        List<Unit> l = f.units();
        int a = 0, b = l.size() - 1;
        while (a <= b) {
            int m = (a + b) >>> 1;
            Unit u = l.get(m);
            if (offset < u.from) b = m - 1;
            else if (offset >= u.to) a = m + 1;
            else return u;
        }
        return null;
    }

    /** Leads that lie inside a unit. */
    public static List<CodeHit> leads(CodeFile f, Unit u) {
        return f.allHits().stream().filter(h -> {
            int o = f.offset(h.line(), h.column());
            return o >= u.from && o < u.to;
        }).toList();
    }

    // ------------------------------------------------------------------ splitting

    static List<Unit> split(CodeFile f) {
        String t = f.text();
        List<int[]> ranges = new ArrayList<>();
        Map<Integer, String> outer = new HashMap<>();
        if (Set.of("python", "ruby").contains(f.lang)) lines(t, ranges);
        else if (f.lang.equals("html")) {
            // scripts of a page are files of their own; markup matters only where something was found in it
            if (f.hits.stream().anyMatch(h -> Set.of("sink", "danger", "secret", "message").contains(h.type()))) chunks(t, 0, t.length(), ranges);
        } else blocks(t, 0, t.length(), ranges, outer, "", 0);
        List<Unit> out = new ArrayList<>();
        for (int[] r : ranges) {
            int a = r[0], b = r[1];
            while (a < b && Character.isWhitespace(t.charAt(a))) a++;
            while (b > a && Character.isWhitespace(t.charAt(b - 1))) b--;
            if (a == b) continue;
            String s = t.substring(a, b);
            out.add(new Unit(Text.sha1(f.lang + "\n" + s.replaceAll("\\s+", " ")).substring(0, 16), f.id, f.name, f.origin, f.lang, name(s, f), a, b, f.line(a), f.column(a), f.line(b - 1), outer.getOrDefault(r[0], ""), skip(s, f.lang)));
        }
        return out;
    }

    private static String skip(String s, String lang) {
        if (LIBRARY.matcher(s).find()) return "library";
        // code outside string literals: translations, icons and tables have next to none
        int code = 0, calls = 0;
        for (int i = 0; i < s.length(); ) {
            int e = lang.equals("python") || lang.equals("ruby") || lang.equals("html") ? i : literal(s, i);
            if (e > i) {
                i = e;
                continue;
            }
            char c = s.charAt(i++);
            if (Character.isLetter(c)) code++;
            if (c == '(') calls++;
        }
        return calls == 0 && !s.contains("=>") && !s.contains("innerHTML") && !Secrets.mask(s).contains("characters hidden]") || code < 12 ? "data" : null;
    }

    private static String name(String s, CodeFile f) {
        Set<String> n = new LinkedHashSet<>();
        Matcher m = NAME.matcher(s);
        while (m.find() && n.size() < 4) {
            String x = m.group(1) != null ? m.group(1) : m.group(2) != null ? m.group(2) : m.group(3);
            if (x.length() > 1 && !KEYWORDS.contains(x)) n.add(x);
        }
        return n.isEmpty() ? s.substring(0, Math.min(200, s.length())).replaceAll("\\s+", " ").replaceFirst("^(.{40}).*", "$1…") : String.join(", ", n);
    }

    /** End of the string, comment, template or regular expression that starts at {@code i}; {@code i} when there is none. */
    static int literal(String t, int i) {
        char c = t.charAt(i);
        int n = t.length();
        if (c == '"' || c == '\'') {
            for (int k = i + 1; k < n; k++) {
                char x = t.charAt(k);
                if (x == '\\') k++;
                else if (x == c) return k + 1;
                else if (x == '\n') return i + 1;   // an apostrophe, not a string
            }
            return i + 1;
        }
        if (c == '`') {
            for (int k = i + 1; k < n; k++) {
                char x = t.charAt(k);
                if (x == '\\') k++;
                else if (x == '`') return k + 1;
                else if (x == '$' && k + 1 < n && t.charAt(k + 1) == '{') {
                    int depth = 0;
                    for (k++; k < n; k++) {
                        char y = t.charAt(k);
                        int e = y == '"' || y == '\'' || y == '`' ? literal(t, k) : k;
                        if (e > k + 1) k = e - 1;
                        else if (y == '{') depth++;
                        else if (y == '}' && --depth == 0) break;
                    }
                }
            }
            return i + 1;
        }
        if (c != '/' || i + 1 >= n) return i;
        char d = t.charAt(i + 1);
        if (d == '/') {
            int e = t.indexOf('\n', i);
            return e < 0 ? n : e;
        }
        if (d == '*') {
            int e = t.indexOf("*/", i + 2);
            return e < 0 ? n : e + 2;
        }
        int p = i - 1;
        while (p >= 0 && (t.charAt(p) == ' ' || t.charAt(p) == '\t')) p--;
        boolean regex = p < 0 || "(,=:[!&|?{};\n+-*%~^<>".indexOf(t.charAt(p)) >= 0 || t.substring(Math.max(0, p - 5), p + 1).matches("(?s).*\\b(return|case|typeof|in)$");
        if (!regex) return i;
        boolean set = false;
        for (int k = i + 1; k < n && k < i + 2000; k++) {
            char x = t.charAt(k);
            if (x == '\\') k++;
            else if (x == '\n') return i;
            else if (x == '[') set = true;
            else if (x == ']') set = false;
            else if (x == '/' && !set) return k + 1;
        }
        return i;
    }

    /** Statements, members and elements of a range; big ones are opened, small neighbours are joined. */
    private static void blocks(String t, int from, int to, List<int[]> out, Map<Integer, String> outer, String context, int level) {
        if (to - from <= MAX) {
            put(out, outer, from, to, context);
            return;
        }
        List<int[]> parts = new ArrayList<>();   // start, end, start and end of the largest bracket block inside
        int depth = 0, start = from, open = 0, bigA = 0, bigB = 0;
        for (int i = from; i < to; ) {
            int e = Math.min(to, literal(t, i));
            if (e > i) {
                i = e;
                continue;
            }
            char c = t.charAt(i++);
            if (c == '{' || c == '(' || c == '[') {
                if (depth++ == 0) open = i;
            } else if ((c == '}' || c == ')' || c == ']') && depth > 0) {
                if (--depth == 0 && i - 1 - open > bigB - bigA) {
                    bigA = open;
                    bigB = i - 1;
                }
            }
            if (depth > 0 || c != ';' && c != ',' && c != '}') continue;
            if (c == '}') {
                int k = i;
                while (k < to && Character.isWhitespace(t.charAt(k))) k++;
                if (k < to && (",;.()[]?:=&|".indexOf(t.charAt(k)) >= 0 || t.substring(k, Math.min(to, k + 8)).matches("(?s)(else|catch|finally|while)\\b.*"))) continue;
            }
            parts.add(new int[]{start, i, bigA, bigB});
            start = i;
            bigA = bigB = 0;
        }
        if (start < to) parts.add(new int[]{start, to, bigA, bigB});
        int a = -1, b = -1;
        for (int[] p : parts) {
            if (p[1] - p[0] > MAX) {
                if (a >= 0) put(out, outer, a, b, context);
                a = -1;
                if (level > 40 || p[3] - p[2] < TARGET / 2) {
                    chunks(t, p[0], p[1], out);
                    continue;
                }
                String head = t.substring(Math.max(p[0], p[2] - 160), p[2]).replaceAll("\\s+", " ").trim();
                String inside = Text.truncate(context.isEmpty() ? head : context + " … " + head, 600);
                int first = out.size();
                blocks(t, p[2], p[3], out, outer, inside, level + 1);
                if (out.size() == first) {
                    chunks(t, p[0], p[1], out);
                    continue;
                }
                // what surrounds the block goes to its first and last piece, so that nothing is left out
                String c = outer.remove(out.get(first)[0]);
                if (p[2] - p[0] > MAX) {
                    int at = out.size();
                    chunks(t, p[0], p[2], out);
                    List<int[]> moved = new ArrayList<>(out.subList(at, out.size()));
                    out.subList(at, out.size()).clear();
                    out.addAll(first, moved);
                    if (c != null) outer.put(p[2], c);
                } else {
                    out.get(first)[0] = p[0];
                    if (c != null) outer.put(p[0], context.isEmpty() ? "" : context);
                }
                if (p[1] - p[3] > MAX) chunks(t, p[3], p[1], out);
                else out.get(out.size() - 1)[1] = p[1];
            } else if (a >= 0 && p[1] - a <= TARGET) {
                b = p[1];
            } else {
                if (a >= 0) put(out, outer, a, b, context);
                a = p[0];
                b = p[1];
            }
        }
        if (a >= 0) put(out, outer, a, b, context);
    }

    private static void put(List<int[]> out, Map<Integer, String> outer, int a, int b, String context) {
        out.add(new int[]{a, b});
        if (!context.isEmpty()) outer.put(a, context);
    }

    /** Text without usable structure. */
    private static void chunks(String t, int from, int to, List<int[]> out) {
        for (int a = from; a < to; ) {
            int b = Math.min(to, a + MAX);
            if (b < to) {
                int nl = t.lastIndexOf('\n', b);
                if (nl > a + MAX / 2) b = nl + 1;
            }
            out.add(new int[]{a, b});
            a = b;
        }
    }

    /** Languages that nest by indentation or keywords. */
    private static void lines(String t, List<int[]> out) {
        List<Integer> cuts = new ArrayList<>(List.of(0));
        Matcher m = LINE_UNIT.matcher(t);
        boolean decorated = false;
        while (m.find()) {
            boolean at = m.group().trim().equals("@");
            if (!decorated && m.start() > 0) cuts.add(m.start());
            decorated = at;
        }
        cuts.add(t.length());
        int a = 0;
        for (int i = 1; i < cuts.size(); i++) {
            int end = cuts.get(i);
            if (i + 1 < cuts.size() && cuts.get(i + 1) - a <= TARGET) continue;
            chunks(t, a, end, out);
            a = end;
        }
    }
}
