package com.omniburp.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.AuthDetector;
import com.omniburp.decode.Codecs;
import com.omniburp.fuzz.InsertionPoint;
import com.omniburp.fuzz.InsertionPoints;
import com.omniburp.idor.Similarity;
import com.omniburp.model.Endpoint;
import com.omniburp.model.ParamLocation;
import com.omniburp.net.BodyFormat;
import com.omniburp.net.RawRequest;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Helpers shared by the built-in checks: insertion points, payload encoding, signatures, comparison. */
public final class Probes {
    private Probes() {}

    /** Parameter-like insertion points: query, body, path placeholders and non-session cookies. */
    public static List<InsertionPoint> params(Endpoint ep, boolean cookies, int max) {
        List<InsertionPoint> out = new ArrayList<>();
        for (InsertionPoint p : InsertionPoints.compute(ep)) {
            boolean keep = switch (p.location) {
                case QUERY, BODY -> true;
                case PATH -> !p.name.startsWith("segment");
                case COOKIE -> cookies && !AuthDetector.SESSION_COOKIE.matcher(p.name).matches();
                default -> false;
            };
            if (keep) out.add(p);
            if (out.size() >= max) break;
        }
        return out;
    }

    public static boolean hasParams(Endpoint ep) {
        try {
            return !params(ep, true, 1).isEmpty();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * The base request with {@code p}'s value replaced by {@code value}, encoded for its location
     * (URL-encoding for query / path / form / cookie, JSON string escaping for JSON bodies).
     */
    public static RawRequest inject(RawRequest base, InsertionPoint p, String value) {
        String encoded = encode(base, p, value);
        return RawRequest.parse(InsertionPoints.render(base, List.of(p), x -> encoded, null));
    }

    /** Encodes {@code value} for the place {@code p} occupies, so the server decodes it back to exactly {@code value}. */
    public static String encode(RawRequest base, InsertionPoint p, String value) {
        return switch (p.location) {
            case QUERY, PATH -> Codecs.urlEncode(value);
            case COOKIE -> cookieEncode(value);
            case HEADER -> value.replaceAll("[\\r\\n]", " ");
            case BODY -> {
                JsonNode json = BodyFormat.json(base.body);
                if (json != null) {
                    int hash = p.name.indexOf('#');
                    if (hash > 0 && json.at(p.name).isMissingNode()) {
                        String doc = json.at(p.name.substring(0, hash)).asText("");
                        boolean quoted = BodyFormat.graphqlArgs(doc).stream()
                                .anyMatch(f -> f.name().equals(p.name.substring(hash + 1)) && BodyFormat.quoted(doc, f));
                        if (!quoted && isNumeric(value)) yield value;
                        String literal = value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "\\r").replace("\n", "\\n");
                        yield jsonEscape(quoted ? literal : "\"" + literal + "\"");
                    }
                    JsonNode at = json.at(p.name);
                    String esc = jsonEscape(value);
                    yield at.isTextual() || at.isMissingNode() ? esc : "\"" + esc + "\"";
                }
                yield switch (BodyFormat.of(base)) {
                    case XML -> BodyFormat.xmlEscape(value);
                    case MULTIPART, OTHER -> value;
                    default -> Codecs.urlEncode(value);
                };
            }
        };
    }

    /** Cookie values keep Base64 / token characters verbatim; only separators and controls are escaped. */
    static String cookieEncode(String s) {
        StringBuilder sb = new StringBuilder();
        for (byte b : Codecs.utf8(s)) {
            int c = b & 0xff;
            if (c <= 0x20 || c >= 0x7f || c == ';' || c == ',' || c == '"' || c == '\\') {
                sb.append('%').append(String.format("%02X", c));
            } else {
                sb.append((char) c);
            }
        }
        return sb.toString();
    }

    public static String jsonEscape(String s) {
        String q = Json.write(s);
        return q.substring(1, q.length() - 1);
    }

    /** True when the request body is a JSON object. */
    public static boolean jsonBody(Endpoint ep) {
        if (ep.latest() == null) return false;
        RawRequest r = RawRequest.parse(ep.latest().request);
        return r.body != null && Json.tryTree(r.body) instanceof com.fasterxml.jackson.databind.node.ObjectNode;
    }

    public static double similarity(Exchange a, Exchange b) {
        return Similarity.score(a.body(), b.body());
    }

    /** First match of any pattern in {@code body} that is absent from {@code baseline}. */
    public static String newMatch(List<Pattern> patterns, String body, String baseline) {
        for (Pattern p : patterns) {
            Matcher m = p.matcher(body);
            if (m.find() && (baseline == null || !p.matcher(baseline).find())) return snippet(body, m.start(), m.end());
        }
        return null;
    }

    public static String snippet(String body, int start, int end) {
        int from = Math.max(0, start - 60);
        int to = Math.min(body.length(), end + 80);
        return body.substring(from, to).replaceAll("\\s+", " ").trim();
    }

    public static String rand(int digits) {
        StringBuilder sb = new StringBuilder();
        java.util.concurrent.ThreadLocalRandom r = java.util.concurrent.ThreadLocalRandom.current();
        sb.append(1 + r.nextInt(9));
        for (int i = 1; i < digits; i++) sb.append(r.nextInt(10));
        return sb.toString();
    }

    public static String letters(int n) {
        StringBuilder sb = new StringBuilder();
        java.util.concurrent.ThreadLocalRandom r = java.util.concurrent.ThreadLocalRandom.current();
        for (int i = 0; i < n; i++) sb.append((char) ('a' + r.nextInt(26)));
        return sb.toString();
    }

    public static String label(InsertionPoint p) {
        return p.location.name().toLowerCase(Locale.ROOT) + ":" + p.name;
    }

    static boolean isNumeric(String v) {
        return Text.isInteger(v) || Text.isNumber(v);
    }

    static boolean isLocation(InsertionPoint p, ParamLocation... locs) {
        for (ParamLocation l : locs) if (p.location == l) return true;
        return false;
    }

    // ------------------------------------------------------------------ signatures

    public static final List<Pattern> SQL_ERRORS = compile(
            "You have an error in your SQL syntax", "check the manual that corresponds to your (MySQL|MariaDB) server version",
            "SQLSTATE\\[\\w+\\]", "Warning: (mysql|mysqli|pg|sqlite|oci|odbc|mssql)_\\w+", "Unclosed quotation mark after the character string",
            "Incorrect syntax near", "Microsoft OLE DB Provider for (SQL Server|ODBC)", "ORA-0\\d{4}", "PLS-\\d{5}",
            "PostgreSQL.{0,40}ERROR", "ERROR:\\s+syntax error at or near", "unterminated quoted string at or near",
            "pg_query\\(\\)", "SQLite(3)?::|SQLITE_ERROR|sqlite3\\.OperationalError|near \"[^\"]{1,40}\": syntax error",
            "Syntax error in SQL statement", "org\\.h2\\.jdbc\\.", "JdbcSQL\\w*Exception", "java\\.sql\\.SQL\\w*Exception",
            "org\\.hibernate\\.(QueryException|exception\\.SQLGrammarException)", "com\\.mysql\\.jdbc", "org\\.postgresql\\.util\\.PSQLException",
            "System\\.Data\\.SqlClient\\.SqlException", "Npgsql\\.", "DB2 SQL error", "Sybase message", "Dynamic SQL Error",
            "SequelizeDatabaseError", "QueryFailedError", "ER_PARSE_ERROR", "psycopg2\\.(errors\\.)?\\w*Error", "django\\.db\\.utils\\.\\w+Error",
            "sqlalchemy\\.exc\\.\\w+Error", "PDOException");

    public static final List<Pattern> TEMPLATE_ERRORS = compile(
            "jinja2\\.exceptions\\.\\w+", "TemplateSyntaxError", "UndefinedError", "Twig[_\\\\]Error", "Twig\\\\Error",
            "freemarker\\.(core|template)\\.\\w+", "FreeMarker template error", "org\\.apache\\.velocity\\.\\w+", "ParseErrorException",
            "org\\.thymeleaf\\.exceptions\\.\\w+", "SpelEvaluationException", "SpelParseException", "Liquid (syntax )?error",
            "Smarty(Compiler)?Exception", "Mako(Exception|\\.exceptions)", "tornado\\.template\\.ParseError",
            "ActionView::Template::Error", "ERB::SyntaxError", "Handlebars\\.Exception|Parse error on line \\d+:", "nunjucks",
            "Template render error", "pug(\\.js)?:\\d+|Pug:\\d+", "doT\\.js", "Razor\\w*Exception|RazorEngine");

    public static final List<Pattern> DESER_ERRORS = compile(
            "java\\.io\\.(StreamCorruptedException|InvalidClassException|OptionalDataException|EOFException|NotSerializableException)",
            "java\\.lang\\.ClassNotFoundException", "invalid stream header", "invalid type code", "ObjectInputStream",
            "_pickle\\.UnpicklingError|pickle\\.UnpicklingError|UnpicklingError", "unpickling stack underflow|invalid load key|pickle data was truncated",
            "unserialize\\(\\): Error at offset|__PHP_Incomplete_Class", "marshal data too short|incompatible marshal file format",
            "System\\.Runtime\\.Serialization\\.SerializationException|BinaryFormatter|End of Stream encountered before parsing was completed",
            "The input stream is not a valid binary format", "Invalid (ViewState|serialized data)",
            "com\\.fasterxml\\.jackson\\.databind\\.exc\\.InvalidTypeIdException", "Could not resolve type id", "Missing type id when trying to resolve",
            "autoType is not support", "com\\.alibaba\\.fastjson", "Newtonsoft\\.Json\\.JsonSerializationException|Could not load type|Type specified in JSON",
            "node-serialize|yaml\\.constructor\\.ConstructorError|could not determine a constructor for the tag", "Psych::DisallowedClass");

    public static final List<Pattern> STACK_TRACES = compile(
            "(?m)^\\s*at [a-zA-Z_$][\\w$]*(\\.[\\w$<>]+)+\\([\\w$]+\\.java:\\d+\\)", "Traceback \\(most recent call last\\)",
            "(?m)^\\s*at .+ \\((?:/|[A-Z]:\\\\|node:|file:).+:\\d+:\\d+\\)", "(?i)<b>(Fatal error|Warning|Parse error)</b>:.+ on line <b>\\d+</b>",
            "System\\.\\w+Exception: .+\\r?\\n\\s+at ", "Server Error in '/' Application", "Whoops, looks like something went wrong",
            "You're seeing this error because you have <code>DEBUG = True</code>", "Werkzeug Debugger", "(?m)^\\s*from .+\\.rb:\\d+:in `");

    static List<Pattern> compile(String... res) {
        List<Pattern> out = new ArrayList<>();
        for (String r : res) out.add(Pattern.compile(r));
        return out;
    }
}
