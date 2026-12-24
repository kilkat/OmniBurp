package com.omniburp.code;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** One piece of source code: a captured script, an inline script, a file recovered from a source map, or a file of the local folder. */
public final class CodeFile {
    /** Where code came from. */
    public enum Source { TRAFFIC, MAP, FOLDER }

    public String id;
    /** URL, or path relative to the local folder. */
    public String name;
    public Source source;
    /** Origin of the site the code belongs to; null for the local folder. */
    public String origin;
    public String lang;
    /** A third-party library: its sinks are not worth listing. */
    public boolean library;
    public int size;
    public int lines;
    public long ts;
    public Boolean inScope;
    /** Names under which the same inline script appeared on other pages. */
    public java.util.Set<String> also = new java.util.concurrent.ConcurrentSkipListSet<>();

    @JsonIgnore
    final transient String text;
    @JsonIgnore
    private transient int[] starts;
    @JsonIgnore
    volatile transient List<CodeHit> hits = List.of();
    @JsonIgnore
    private transient List<CodeUnits.Unit> units;
    /** Results of external engines, by engine. */
    @JsonIgnore
    final transient Map<String, List<CodeHit>> sast = new java.util.concurrent.ConcurrentHashMap<>();
    @JsonIgnore
    private transient List<Secrets.Span> spans;

    CodeFile(String id, String name, Source source, String origin, String lang, String text) {
        this.id = id;
        this.name = name;
        this.source = source;
        this.origin = origin;
        this.lang = lang;
        this.text = text;
        this.size = text.length();
        this.ts = System.currentTimeMillis();
        int n = 1;
        for (int i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) n++;
        this.lines = n;
    }

    private synchronized int[] starts() {
        if (starts == null) {
            int[] s = new int[lines + 1];
            int n = 1;
            for (int i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) s[n++] = i + 1;
            s[lines] = text.length() + 1;
            starts = s;
        }
        return starts;
    }

    /** 1-based line of an offset. */
    int line(int offset) {
        int i = Arrays.binarySearch(starts(), 0, lines, offset);
        return i >= 0 ? i + 1 : -i - 1;
    }

    /** 1-based column of an offset. */
    int column(int offset) {
        return offset - starts()[line(offset) - 1] + 1;
    }

    int offset(int line, int column) {
        int l = Math.max(1, Math.min(lines, line));
        return Math.min(text.length(), starts()[l - 1] + Math.max(0, column - 1));
    }

    /** The code around an offset, on one line. */
    String around(int from, int to, int before, int after) {
        int a = Math.max(0, from - before), b = Math.min(text.length(), to + after);
        return text.substring(a, b).replaceAll("\\s+", " ").trim();
    }

    /** Detected code as it appears in {@link #around}. */
    String match(int from, int to) {
        return Secrets.mask(Text.truncate(text.substring(from, Math.min(text.length(), to)).replaceAll("\\s+", " ").trim(), 300));
    }

    synchronized List<Secrets.Span> spans() {
        if (spans == null) spans = Secrets.spans(text);
        return spans;
    }

    /**
     * Numbered lines for reading. Minified code has lines of many kilobytes, so at most {@code max} characters are returned and a
     * position inside a long line is given as line and column.
     */
    public String read(int line, int column, int count, int max) {
        int l = Math.max(1, Math.min(lines, line)), end = Math.min(lines, l + Math.max(1, count) - 1);
        StringBuilder sb = new StringBuilder();
        for (int i = l; i <= end && sb.length() < max; i++) {
            int a = starts()[i - 1], b = Math.max(a, starts()[i] - 1), from = i == l && column > 1 ? Math.min(b, a + column - 1) : a;
            String s = text.substring(from, Math.min(b, from + max - sb.length()));
            sb.append(i).append(from > a ? ":" + (from - a + 1) : "").append(": ").append(s.stripTrailing());
            if (from + s.length() < b) sb.append(" …[line continues at column ").append(from - a + s.length() + 1).append(']');
            sb.append('\n');
        }
        return sb.toString();
    }

    public Map<String, Integer> counts() {
        Map<String, Integer> m = new LinkedHashMap<>();
        for (CodeHit h : allHits()) m.merge(h.type(), 1, Integer::sum);
        return m;
    }

    synchronized List<CodeUnits.Unit> units() {
        if (units == null) units = List.copyOf(CodeUnits.split(this));
        return units;
    }

    List<CodeHit> allHits() {
        if (sast.isEmpty()) return hits;
        List<CodeHit> l = new ArrayList<>(hits);
        sast.values().forEach(l::addAll);
        return l;
    }

    public int offsetOf(int line, int column) {
        return offset(line, column);
    }

    public String text() {
        return text;
    }
}
