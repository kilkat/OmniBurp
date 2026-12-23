package com.omniburp.net;

import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Structured request bodies beyond JSON and urlencoded forms: multipart/form-data and XML / SOAP.
 * Fields are located by character offset, so replacing one leaves every other byte of the body as captured.
 */
public final class BodyFormat {
    public enum Type { NONE, JSON, FORM, MULTIPART, XML, OTHER }

    /** An editable value inside the body. {@code start}/{@code end} delimit it in the body text. */
    public record Field(String name, String value, int start, int end) {}

    private static final int MAX_FIELDS = 300;
    private static final Pattern BOUNDARY = Pattern.compile("(?i)boundary=(?:\"([^\"]+)\"|([^;\\s]+))");
    private static final Pattern DISPOSITION_NAME = Pattern.compile("(?i)[;\\s]name=(?:\"([^\"]*)\"|([^;\\s]+))");
    private static final Pattern DISPOSITION_FILE = Pattern.compile("(?i)[;\\s]filename=(?:\"([^\"]*)\"|([^;\\s]+))");

    /** Name of the insertion point that replaces a whole unstructured text body. */
    public static final String RAW_FIELD = "@raw";

    private static final Pattern FRAME = Pattern.compile("^\\d{1,3}(?:/[\\w/-]+,)?\\d*(?=[\\[{])");
    private static final Pattern GRAPHQL_ARG = Pattern.compile("([A-Za-z_]\\w*)\\s*:\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|(-?\\d+(?:\\.\\d+)?)(?![\\w.]))");

    private BodyFormat() {}

    /** Socket.IO / Engine.IO packet prefix in front of a JSON payload ({@code 42["event",…]}), or "". */
    public static String framePrefix(String body) {
        if (body == null || body.isEmpty() || !Character.isDigit(body.charAt(0))) return "";
        Matcher m = FRAME.matcher(body);
        return m.find() ? m.group() : "";
    }

    /** The JSON document of a body, looking through a Socket.IO prefix; null when it is not JSON. */
    public static com.fasterxml.jackson.databind.JsonNode json(String body) {
        return body == null ? null : Json.tryTree(body.substring(framePrefix(body).length()));
    }

    /** Literal arguments written inside a GraphQL document, e.g. {@code user(id: 7, name: "bob")}. */
    public static List<Field> graphqlArgs(String document) {
        List<Field> out = new ArrayList<>();
        if (document == null || document.indexOf('(') < 0 || document.indexOf('{') < 0) return out;
        Map<String, Integer> seen = new HashMap<>();
        Matcher m = GRAPHQL_ARG.matcher(document);
        while (m.find() && out.size() < 50) {
            int g = m.group(2) != null ? 2 : 3;
            out.add(new Field(unique(seen, m.group(1)), m.group(g), m.start(g), m.end(g)));
        }
        return out;
    }

    /** True when the replaced field sits between the quotes of a GraphQL string literal. */
    public static boolean quoted(String document, Field f) {
        return f.start() > 0 && document.charAt(f.start() - 1) == '"';
    }

    /**
     * Shortens uploaded file contents so a multipart request stays small and replayable. Other bodies are returned unchanged.
     */
    public static String shrink(String contentType, String body, int keep) {
        if (body == null || body.length() <= keep || of(contentType, body) != Type.MULTIPART) return body;
        StringBuilder sb = new StringBuilder(body);
        List<Field> fs = fields(contentType, body);
        for (int i = fs.size() - 1; i >= 0; i--) {
            Field f = fs.get(i);
            if (f.name().endsWith("@content") && f.end() - f.start() > keep) sb.delete(f.start() + keep, f.end());
        }
        return sb.toString();
    }

    public static Type of(RawRequest r) {
        return of(r.header("Content-Type"), r.body);
    }

    public static Type of(String contentType, String body) {
        if (body == null || body.isEmpty()) return Type.NONE;
        if (json(body) != null) return Type.JSON;
        String ct = Text.nz(contentType).toLowerCase(Locale.ROOT);
        if (ct.contains("multipart/")) return boundary(contentType) != null ? Type.MULTIPART : Type.OTHER;
        if (ct.contains("x-www-form-urlencoded")) return Type.FORM;
        String t = body.stripLeading();
        if (t.startsWith("<") && (ct.isEmpty() || ct.contains("xml") || ct.contains("text/plain"))) return Type.XML;
        if (ct.isEmpty() && body.contains("=") && !body.contains("\n")) return Type.FORM;
        return Type.OTHER;
    }

    public static List<Field> fields(RawRequest r) {
        return fields(r.header("Content-Type"), r.body);
    }

    /** Editable fields of a multipart or XML body (empty for other types, which have their own handling). */
    public static List<Field> fields(String contentType, String body) {
        return switch (of(contentType, body)) {
            case MULTIPART -> multipart(boundary(contentType), body);
            case XML -> xml(body);
            default -> List.of();
        };
    }

    /** Returns the body with the named fields replaced; values are inserted verbatim. */
    public static String replace(String contentType, String body, Map<String, String> values) {
        List<Field> fs = fields(contentType, body);
        StringBuilder sb = new StringBuilder(body);
        for (int i = fs.size() - 1; i >= 0; i--) {
            Field f = fs.get(i);
            String v = values.get(f.name());
            if (v != null) sb.replace(f.start(), f.end(), v);
        }
        return sb.toString();
    }

    public static String xmlEscape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&apos;");
    }

    static String xmlUnescape(String s) {
        return s.indexOf('&') < 0 ? s : s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
    }

    // ------------------------------------------------------------------ multipart

    static String boundary(String contentType) {
        Matcher m = BOUNDARY.matcher(Text.nz(contentType));
        return !m.find() ? null : m.group(1) != null ? m.group(1) : m.group(2);
    }

    /** Fields are named after the form field; uploads expose {@code field@filename} and {@code field@content}. */
    private static List<Field> multipart(String boundary, String body) {
        List<Field> out = new ArrayList<>();
        Map<String, Integer> seen = new HashMap<>();
        String delim = "--" + boundary;
        int at = body.indexOf(delim);
        while (at >= 0 && out.size() < MAX_FIELDS) {
            int lineEnd = body.indexOf('\n', at + delim.length());
            if (lineEnd < 0 || body.startsWith("--", at + delim.length())) break;
            int next = body.indexOf(delim, lineEnd);
            if (next < 0) break;
            int head = lineEnd + 1;
            int sepLen = 4;
            int sep = body.indexOf("\r\n\r\n", head);
            int lf = body.indexOf("\n\n", head);
            if (sep < 0 || (lf >= 0 && lf < sep)) {
                sep = lf;
                sepLen = 2;
            }
            if (sep >= 0 && sep < next) {
                String headers = body.substring(head, sep);
                int start = sep + sepLen;
                int end = next;
                if (end > start && body.charAt(end - 1) == '\n') end--;
                if (end > start && body.charAt(end - 1) == '\r') end--;
                Matcher n = DISPOSITION_NAME.matcher(headers);
                if (n.find()) {
                    String name = unique(seen, n.group(1) != null ? n.group(1) : n.group(2));
                    Matcher f = DISPOSITION_FILE.matcher(headers);
                    if (f.find()) {
                        int g = f.group(1) != null ? 1 : 2;
                        out.add(new Field(name + "@filename", f.group(g), head + f.start(g), head + f.end(g)));
                        out.add(new Field(name + "@content", Text.truncate(body.substring(start, end), 400), start, end));
                    } else {
                        out.add(new Field(name, body.substring(start, end), start, end));
                    }
                }
            }
            at = next;
        }
        return out;
    }

    private static String unique(Map<String, Integer> seen, String name) {
        int n = seen.merge(name, 1, Integer::sum);
        return n == 1 ? name : name + "[" + n + "]";
    }

    // ------------------------------------------------------------------ XML

    /** Leaf text nodes ({@code /Envelope/Body/GetUser/id}) and non-namespace attributes ({@code …/@name}). */
    private static List<Field> xml(String s) {
        List<Field> out = new ArrayList<>();
        Map<String, Integer> seen = new HashMap<>();
        List<String> stack = new ArrayList<>();
        List<Integer> textStart = new ArrayList<>();
        List<Boolean> leaf = new ArrayList<>();
        int i = 0;
        while (i < s.length() && out.size() < MAX_FIELDS) {
            int lt = s.indexOf('<', i);
            if (lt < 0) break;
            if (s.startsWith("<!--", lt)) {
                i = after(s, "-->", lt);
                continue;
            }
            if (s.startsWith("<![CDATA[", lt)) {
                i = after(s, "]]>", lt);
                continue;
            }
            if (s.startsWith("<?", lt)) {
                i = after(s, "?>", lt);
                continue;
            }
            if (s.startsWith("<!", lt)) {
                i = after(s, ">", lt);
                continue;
            }
            int gt = tagEnd(s, lt);
            if (gt < 0) break;
            if (s.charAt(lt + 1) == '/') {
                if (stack.isEmpty()) break;
                int d = stack.size() - 1;
                if (leaf.get(d)) {
                    int a = textStart.get(d), b = lt;
                    if (s.startsWith("<![CDATA[", a) && s.startsWith("]]>", b - 3)) {
                        a += 9;
                        b -= 3;
                    }
                    if (b >= a) out.add(new Field(unique(seen, path(stack)), xmlUnescape(s.substring(a, b)), a, b));
                }
                stack.remove(d);
                textStart.remove(d);
                leaf.remove(d);
            } else {
                if (!leaf.isEmpty()) leaf.set(leaf.size() - 1, false);
                boolean selfClosing = s.charAt(gt - 1) == '/';
                int e = lt + 1;
                while (e < gt && !Character.isWhitespace(s.charAt(e)) && s.charAt(e) != '/') e++;
                stack.add(local(s.substring(lt + 1, e)));
                textStart.add(gt + 1);
                leaf.add(true);
                attributes(s, e, gt, path(stack), seen, out);
                if (selfClosing) {
                    int d = stack.size() - 1;
                    stack.remove(d);
                    textStart.remove(d);
                    leaf.remove(d);
                }
            }
            i = gt + 1;
        }
        return out;
    }

    private static final Pattern ATTR = Pattern.compile("([\\w:.-]+)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')");

    private static void attributes(String s, int from, int to, String path, Map<String, Integer> seen, List<Field> out) {
        Matcher m = ATTR.matcher(s).region(from, to);
        while (m.find()) {
            String n = m.group(1);
            if (n.startsWith("xmlns") || n.startsWith("xsi:") || n.startsWith("xml:")) continue;
            int g = m.group(2) != null ? 2 : 3;
            out.add(new Field(unique(seen, path + "/@" + n), xmlUnescape(m.group(g)), m.start(g), m.end(g)));
        }
    }

    private static int tagEnd(String s, int lt) {
        char quote = 0;
        for (int i = lt + 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') quote = c;
            else if (c == '>') return i;
        }
        return -1;
    }

    private static int after(String s, String end, int from) {
        int i = s.indexOf(end, from);
        return i < 0 ? s.length() : i + end.length();
    }

    private static String local(String qname) {
        return qname.substring(qname.indexOf(':') + 1);
    }

    private static String path(List<String> stack) {
        return "/" + String.join("/", stack);
    }
}
