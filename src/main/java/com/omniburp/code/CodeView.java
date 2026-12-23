package com.omniburp.code;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Code as the dashboard shows it: the exact expressions in which something was found are marked and only a few lines around them
 * are included. Long lines of minified code are divided at statements, so a detection stands out there too. Credentials are hidden.
 */
public final class CodeView {
    private static final int WIDE = 240;
    private static final int PART = 150;
    private static final int BEFORE = 5;
    private static final int AFTER = 6;
    private static final int MAX_ROWS = 600;
    private static final int MAX_MARK = 2000;
    /** Leads that point at code worth looking at. Routes, hosts and comments are marked only when they are what was opened. */
    private static final Set<String> SHOWN = Set.of("sast", "secret", "sink", "message", "danger", "access");

    /** A place where something was found. {@code issue} is the id of a saved vulnerability; {@code main} is what the operator opened. */
    public record Mark(int from, int to, String title, String severity, String type, String issue, boolean main) {
        private int weight() {
            return (main ? 100 : 0) + ("issue".equals(type) ? 50 : 0) + switch (severity) {
                case "critical" -> 5;
                case "high" -> 4;
                case "medium" -> 3;
                case "low" -> 2;
                default -> 1;
            };
        }

        private Mark asMain() {
            return new Mark(from, to, title, severity, type, issue, true);
        }
    }

    private record Row(int from, int to, int line, int column) {}

    private CodeView() {}

    // ------------------------------------------------------------------ marks

    /** Everything found in a file: leads, analyzer results and saved vulnerabilities that are not dismissed. */
    public static List<Mark> marks(CodeFile f, List<AuditStore.Issue> issues) {
        List<Mark> l = new ArrayList<>();
        for (CodeHit h : f.allHits()) if (SHOWN.contains(h.type())) l.add(of(f, h));
        for (AuditStore.Issue i : issues) {
            if (!f.id.equals(i.fileId) || !i.status.equals("open") && !i.status.equals("verified")) continue;
            int[] at = locate(f, i);
            if (at != null) l.add(new Mark(at[0], at[1], i.title, i.severity, "issue", i.id, false));
        }
        l.sort(Comparator.comparingInt(Mark::from));
        return l;
    }

    private static Mark of(CodeFile f, CodeHit h) {
        return new Mark(f.offset(h.line(), h.column()), f.offset(h.endLine(), h.endColumn()), h.title(), h.severity(), h.type(), null, false);
    }

    /** Remembers which expression an issue is about, so that it is found again when the code moves and can be shown when it is gone. */
    public static void mark(AuditStore.Issue i, CodeFile f, int from, int to) {
        i.line = f.line(from);
        i.column = f.column(from);
        i.endLine = f.line(to);
        i.endColumn = f.column(to);
        i.length = to - from;
        i.mark = Text.sha1(f.text.substring(from, to));
        i.view = snapshot(f, from, to, i.title, i.severity);
    }

    /** Where an issue's expression is now; null when the code has changed. */
    static int[] locate(CodeFile f, AuditStore.Issue i) {
        if (i.mark == null) {   // saved by an earlier version, which kept only the place where it starts
            return i.line < 1 || i.line > f.lines ? null : range(f, i.line, i.column);
        }
        int at = f.offset(i.line, i.column);
        if (same(f, at, i)) return new int[]{at, at + i.length};
        for (CodeUnits.Unit u : f.units()) if (u.id().equals(i.unit) && same(f, u.from() + i.offset, i)) return new int[]{u.from() + i.offset, u.from() + i.offset + i.length};
        return null;
    }

    private static boolean same(CodeFile f, int at, AuditStore.Issue i) {
        return at >= 0 && at + i.length <= f.text.length() && Text.sha1(f.text.substring(at, at + i.length)).equals(i.mark);
    }

    /** The code meant by a position without an end: the whole line, or the rest of the statement. */
    public static int[] range(CodeFile f, int line, int column) {
        int a = f.offset(line, column), end = f.text.indexOf('\n', a);
        if (end < 0) end = f.text.length();
        if (column <= 1) while (a < end && Character.isWhitespace(f.text.charAt(a))) a++;
        if (end - a > PART) {
            int stop = a + PART;
            for (int i = a + 1; i < stop; i++) {
                if (f.text.charAt(i) == ';') {
                    stop = i;
                    break;
                }
            }
            end = stop;
        }
        while (end > a + 1 && Character.isWhitespace(f.text.charAt(end - 1))) end--;
        return new int[]{a, Math.max(a, end)};
    }

    // ------------------------------------------------------------------ views

    /** The code around one position. What was found there decides how much of it is marked. */
    public static ObjectNode at(CodeFile f, List<Mark> marks, int line, int column, int[] rows) {
        int at = f.offset(line, column);
        Mark m = marks.stream().filter(x -> x.from == at).max(Comparator.comparingInt(Mark::weight))
                .or(() -> f.allHits().stream().filter(h -> h.line() == line && h.column() == column).findFirst().map(h -> of(f, h))).orElseGet(() -> {
                    int[] r = range(f, line, column);
                    return new Mark(r[0], r[1], "", "info", "", null, false);
                });
        return focus(f, marks, m, rows);
    }

    /** The code around a saved vulnerability, or as it was when it was saved if the code has changed or is no longer loaded. */
    public static ObjectNode issue(CodeFile f, List<Mark> marks, AuditStore.Issue i, int[] rows) {
        int[] at = f == null ? null : locate(f, i);
        if (at != null) return focus(f, marks, new Mark(at[0], at[1], i.title, i.severity, "issue", i.id, false), rows);
        return i.view == null ? null : i.view.deepCopy().put("saved", true);
    }

    /** One audited unit: the places where something was found in it, or all of it when nothing was. */
    public static ObjectNode unit(CodeFile f, List<Mark> marks, CodeUnits.Unit u, int[] rows) {
        List<Row> all = rows(f);
        int first = row(all, u.from()), last = row(all, Math.max(u.from(), u.to() - 1));
        List<Mark> in = marks.stream().filter(m -> m.from >= u.from() && m.from < u.to()).toList();
        return render(f, marks, all, rows != null ? List.of(rows) : in.isEmpty() ? List.of(new int[]{first, last + 1}) : around(all, in, first, last + 1), in.size());
    }

    /** A whole file, folded to the places where something was found. */
    public static ObjectNode file(CodeFile f, List<Mark> marks, int[] rows) {
        List<Row> all = rows(f);
        return render(f, marks, all, rows != null ? List.of(rows) : marks.isEmpty() ? List.of(new int[]{0, 120}) : around(all, marks, 0, all.size()), marks.size());
    }

    /** A small excerpt that is kept with a finding, independent of the file. */
    public static ObjectNode snapshot(CodeFile f, int from, int to, String title, String severity) {
        List<Row> all = rows(f);
        Mark m = new Mark(from, to, title, severity, "issue", null, true);
        return render(f, List.of(m), all, around(all, List.of(m), 0, all.size()), 1);
    }

    private static ObjectNode focus(CodeFile f, List<Mark> marks, Mark main, int[] rows) {
        List<Row> all = rows(f);
        List<Mark> l = new ArrayList<>(marks);
        l.removeIf(m -> m.from == main.from && m.to == main.to && m.title.equals(main.title));
        l.add(main.asMain());
        return render(f, l, all, rows != null ? List.of(rows) : around(all, List.of(main), 0, all.size()), l.size() - (main.title.isEmpty() ? 1 : 0));
    }

    private static List<int[]> around(List<Row> all, List<Mark> marks, int min, int max) {
        List<int[]> out = new ArrayList<>();
        for (Mark m : marks) {
            int a = Math.max(min, row(all, m.from) - BEFORE), b = Math.min(max, row(all, Math.max(m.from, m.to - 1)) + AFTER + 1);
            if (a - min <= 2) a = min;   // folding a line or two would only hide them
            if (max - b <= 2) b = max;
            int[] last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last != null && a <= last[1] + 2) last[1] = Math.max(last[1], b);
            else out.add(new int[]{a, b});
        }
        return out;
    }

    // ------------------------------------------------------------------ rows

    /** Lines; long ones in several pieces, cut where a statement ends. */
    private static List<Row> rows(CodeFile f) {
        String t = f.text;
        List<Row> out = new ArrayList<>(f.lines + 16);
        for (int line = 1, a = 0; line <= f.lines; line++) {
            int nl = t.indexOf('\n', a), end = nl < 0 ? t.length() : nl;
            int b = end > a && t.charAt(end - 1) == '\r' ? end - 1 : end, p = a;
            if (b - a > WIDE) {
                while (b - p > PART * 3 / 2) {
                    int c = Math.min(b, cut(f, p));
                    out.add(new Row(p, c, line, p - a + 1));
                    p = c;
                }
            }
            if (p < b || p == a) out.add(new Row(p, b, line, p - a + 1));
            a = end + 1;
        }
        return out;
    }

    private static int cut(CodeFile f, int from) {
        String t = f.text;
        int limit = from + PART, at = -1;
        for (int i = limit - 1; i > from + 50 && at < 0; i--) if (";{}".indexOf(t.charAt(i)) >= 0) at = i + 1;
        for (int i = limit - 1; i > from + 50 && at < 0; i--) if (", )|&".indexOf(t.charAt(i)) >= 0) at = i + 1;
        if (at < 0) at = limit;
        for (Secrets.Span s : f.spans()) if (s.from() < at && at < s.to()) at = s.to();
        return at < t.length() && Character.isLowSurrogate(t.charAt(at)) ? at + 1 : at;
    }

    private static int row(List<Row> all, int offset) {
        int a = 0, b = all.size() - 1;
        while (a < b) {
            int m = (a + b + 1) >>> 1;
            if (all.get(m).from <= offset) a = m;
            else b = m - 1;
        }
        return a;
    }

    /** {@code ranges} are row numbers, end exclusive. */
    private static ObjectNode render(CodeFile f, List<Mark> marks, List<Row> all, List<int[]> ranges, int found) {
        List<Mark> l = new ArrayList<>();
        for (Mark m : marks) l.add(fit(f, m));
        ObjectNode o = Json.obj().put("id", f.id).put("name", f.name).put("lang", f.lang).put("lines", f.lines).put("size", f.size).put("total", all.size()).put("found", found);
        ArrayNode out = o.putArray("rows");
        int next = 0;
        for (int[] r : ranges) {
            for (int i = Math.max(next, r[0]); i < Math.min(all.size(), r[1]) && out.size() < MAX_ROWS; i++) {
                row(f, l, all.get(i), out.addObject().put("i", i));
                next = i + 1;
            }
        }
        return o;
    }

    /** Within the text, not absurdly long, and never cutting a hidden credential in two. */
    private static Mark fit(CodeFile f, Mark m) {
        int n = f.text.length(), a = Math.max(0, Math.min(n, m.from)), b = Math.max(a, Math.min(n, Math.min(m.to, a + MAX_MARK)));
        for (Secrets.Span s : f.spans()) {
            if (s.from() < a && a < s.to()) a = s.from();
            if (s.from() < b && b < s.to()) b = s.to();
        }
        return new Mark(a, b, m.title, m.severity, m.type, m.issue, m.main);
    }

    private static void row(CodeFile f, List<Mark> marks, Row r, ObjectNode o) {
        o.put("n", r.line);
        if (r.column > 1) o.put("c", r.column);
        List<Mark> in = new ArrayList<>();
        TreeSet<Integer> cuts = new TreeSet<>(List.of(r.from, r.to));
        for (Mark m : marks) {
            if (m.from >= r.to || m.to <= r.from) continue;
            in.add(m);
            cuts.add(Math.max(r.from, m.from));
            cuts.add(Math.min(r.to, m.to));
        }
        ArrayNode parts = o.putArray("p");
        Integer a = null;
        Mark before = null;
        ObjectNode last = null;
        for (int b : cuts) {
            if (a != null && b > a) {
                int x = a;
                Mark m = in.stream().filter(k -> k.from <= x && k.to >= b).max(Comparator.comparingInt(Mark::weight)).orElse(null);
                String s = text(f, a, b);
                if (last != null && m == before) {
                    last.put("t", last.path("t").asText() + s);
                } else {
                    last = parts.addObject().put("t", s);
                    if (m != null) last.put("s", m.severity);
                    if (m != null && m.main) last.put("main", true);
                }
                before = m;
            }
            a = b;
        }
        // the explanation goes below the line in which the marked code ends
        List<Mark> ends = in.stream().filter(m -> m.to <= r.to && !m.title.isEmpty()).sorted(Comparator.comparingInt((Mark m) -> -m.weight())).toList();
        if (ends.isEmpty()) return;
        ArrayNode notes = o.putArray("notes");
        Set<String> seen = new java.util.HashSet<>();
        for (Mark m : ends) {
            if (!seen.add(m.title) || notes.size() >= 6) continue;
            ObjectNode n = notes.addObject().put("title", m.title).put("severity", m.severity).put("type", m.type);
            if (m.issue != null) n.put("issue", m.issue);
            if (m.main) n.put("main", true);
        }
    }

    private static String text(CodeFile f, int a, int b) {
        StringBuilder sb = new StringBuilder();
        int p = a;
        for (Secrets.Span s : f.spans()) {
            if (s.to() <= a || s.from() >= b) continue;
            sb.append(f.text, p, Math.max(p, s.from()));
            if (s.from() >= a) sb.append(s.shown());   // a key of many lines is mentioned once
            p = s.to();
        }
        return sb.append(f.text, Math.min(p, b), b).toString();
    }
}
