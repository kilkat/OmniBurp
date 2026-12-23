package com.omniburp.code;

import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds leads in source code with patterns: routes, credentials, dangerous calls, client-side access checks. Works on minified
 * bundles as well as on server code in the common web languages. Nothing is executed.
 */
public final class CodeAnalyzer {
    private static final int MAX_HITS = 1500;
    private static final int MAX_PER_KIND = 40;

    // ------------------------------------------------------------------ client side

    private static final String IN = "(?:\\$\\{[^}`]{0,120}\\}|[^\"'`\\s<>\\\\])";
    private static final Pattern PATH = Pattern.compile("([\"'`])("
            + "(?:https?:|wss?:)?//[\\w.-]+" + IN + "{0,300}"
            + "|/(?![/*])" + IN + "{1,300}"
            + "|\\$\\{[^}`]{1,120}\\}/" + IN + "{1,300}"
            + "|(?:api|rest|graphql|services?|ajax|v\\d)/" + IN + "{1,200}"
            + "|[\\w./-]{1,150}\\.(?:php|aspx?|ashx|asmx|jspx?|do|action|cgi|cfm)(?:\\?" + IN + "{0,200})?"
            + ")\\1");
    private static final Pattern CONCAT = Pattern.compile("\\G\\s*(?:\\+\\s*|\\.concat\\(|,\\s*)([\\w$.\\[\\]]{1,60}(?:\\([\\w$.]{0,60}\\))?)\\s*(?:(?:\\+|,)\\s*([\"'`])([^\"'`\\s<>]{0,200})\\2)?");
    private static final Pattern STATIC_FILE = Pattern.compile("(?i).*\\.(css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp[34]|webm|wav|html?|txt|md|scss|less|vue|tsx?|jsx)([?#].*)?$");
    private static final Pattern SCRIPT_FILE = Pattern.compile("(?i).*\\.(m?js|js\\.map)([?#].*)?$");
    private static final Pattern CALL_BEFORE = Pattern.compile("(?i)\\.(get|post|put|patch|delete|head|options)\\s*(?:<[^<>]{0,60}>)?\\(\\s*$");
    private static final Pattern XHR_BEFORE = Pattern.compile("(?i)\\.open\\(\\s*[\"'`](\\w{3,8})[\"'`]\\s*,\\s*$");
    private static final Pattern METHOD_NEAR = Pattern.compile("(?i)\\b(?:method|type)[\"']?\\s*:\\s*[\"'`](get|post|put|patch|delete)[\"'`]");
    private static final Pattern OBJECT_NEAR = Pattern.compile("(?:\\b(?:params|data|body|json|query|variables)[\"']?\\s*:\\s*|JSON\\.stringify\\(\\s*|,\\s*)\\{([^{}]{1,500})\\}");
    private static final Pattern KEY = Pattern.compile("(?:^|,)\\s*[\"']?([A-Za-z_$][\\w$-]{0,40})[\"']?\\s*(?=[:,]|$)");
    private static final Pattern NOT_A_SITE = Pattern.compile("(?i)(www\\.)?(w3\\.org|schemas\\.\\w+\\.\\w+|xmlsoap\\.org|reactjs\\.org|react\\.dev|github\\.com|mozilla\\.org|developer\\.mozilla\\.org|npmjs\\.com|jquery\\.com|"
            + "example\\.(com|org)|localhost|fb\\.me|angular\\.(io|dev)|vuejs\\.org|nextjs\\.org|webpack\\.js\\.org|momentjs\\.com|opensource\\.org|apache\\.org|bugs\\.\\S+|stackoverflow\\.com|goo\\.gl|bit\\.ly)");
    private static final Pattern LIBRARY = Pattern.compile("(?i).*(jquery|react(-dom)?|angular|vue|bootstrap|lodash|underscore|moment|polyfill|vendors?|core-js|gtm|gtag|analytics|recaptcha|sentry|datatables|select2|swagger-ui|"
            + "node_modules|webpack/runtime|runtime)[\\w.~-]*\\.(m?js|ts)([?#].*)?$");

    private static final Pattern TAINT = Pattern.compile("location\\s*\\.\\s*(?:hash|search|href)|document\\.(?:referrer|URL|documentURI)|window\\.name|URLSearchParams|\\.data\\b.{0,40}message|searchParams|decodeURIComponent\\(");

    private record Rule(String type, String title, String severity, Pattern p) {}

    private static final List<Rule> SINKS = List.of(
            rule("sink", "HTML written into the page", "info", "\\.(?:innerHTML|outerHTML|srcdoc)\\s*\\+?=(?!=)|\\.insertAdjacentHTML\\(|\\bdocument\\.write(?:ln)?\\("),
            rule("sink", "Framework escaping switched off", "low", "dangerouslySetInnerHTML|\\bv-html\\b|bypassSecurityTrust\\w+|\\bng-bind-html-unsafe\\b|\\$sce\\.trustAsHtml"),
            rule("sink", "jQuery HTML sink", "info", "\\$\\([^()]{0,80}\\)\\.(?:html|append|prepend|after|before)\\((?!\\s*\\))"),
            rule("sink", "Code built from strings", "low", "\\beval\\((?!\\s*\\))|\\bnew Function\\(|\\bset(?:Timeout|Interval)\\(\\s*[\"'`]"),
            rule("sink", "Navigation from script", "info", "\\b(?:window\\.|document\\.)?location(?:\\.href)?\\s*=(?!=)\\s*(?![\"'`])|\\blocation\\.(?:assign|replace)\\(\\s*(?![\"'`])"),
            rule("message", "postMessage to any origin", "low", "\\.postMessage\\([^;]{1,200}?,\\s*[\"'`]\\*[\"'`]"));
    private static final Pattern MESSAGE = Pattern.compile("addEventListener\\(\\s*[\"'`]message[\"'`]|\\bonmessage\\s*=");
    private static final Pattern ACCESS = Pattern.compile("(?i)\\b(?:is_?(?:super_?)?admin(?:istrator)?|is_?super_?user|is_?staff|has_?(?:role|permission|access)\\(|can_?(?:edit|delete|manage)\\w*|user_?role|role\\s*[!=]==?\\s*[\"'`]\\w+[\"'`]|"
            + "roles?\\.includes\\(|permissions?\\.includes\\(|feature_?flags?\\b|enable_?debug|debug_?mode|is_?internal|is_?premium)");
    private static final Pattern COMMENT = Pattern.compile("(?i)(?:(?<![:\"'`\\w])//|/\\*|<!--|(?m:^)\\s*#)[^\\n]{0,80}?\\b(todo|fixme|hack|xxx|security|insecure|vulnerab\\w*|password|credentials?|temporary|deprecated|backdoor|bypass|do not (?:ship|deploy|commit))\\b[^\\n]{0,160}");
    private static final Pattern SOURCE_MAP = Pattern.compile("[#@]\\s*sourceMappingURL=([^\\s*]{1,2000})");
    private static final Pattern HTML_LINK = Pattern.compile("(?i)<(form|a|iframe|link|script)\\b([^>]{0,1500})>");
    private static final Pattern ATTRIBUTE = Pattern.compile("(?i)\\b(action|href|src|method|formaction)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'>]+))");
    private static final Pattern FIELD_NAME = Pattern.compile("(?i)<(?:input|select|textarea|button)\\b[^>]{0,500}?\\bname\\s*=\\s*[\"']?([\\w.\\[\\]$:-]{1,80})");

    // ------------------------------------------------------------------ server side

    private static final String TAINTED = "(?:request|\\breq\\b|\\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)|\\bparams?\\b|getParameter|args\\b|\\binput\\b|Request\\.|user_?input|query)";

    private static final List<Rule> DANGERS = List.of(
            rule("danger", "SQL statement built from strings", "high", "(?i)[\"'`](?:select|insert\\s+into|update|delete\\s+from)\\s[^\"`\\n]{0,300}?(?:[\"'`]{1,2}\\s*(?:\\+|\\.(?!\\w+\\()|%|\\|\\||&)\\s*[\\w$(]|\\$\\{|\\{\\w[\\w.\\[\\]\"']*\\}|\\$\\w)"),
            rule("danger", "Raw query helper", "medium", "\\b(?:createNativeQuery|executeQuery|FromSqlRaw|ExecuteSqlRaw|sequelize\\.query|\\$queryRawUnsafe|knex\\.raw|DB::raw|whereRaw|RawSQL|\\.extra\\()\\s*\\(?"),
            rule("danger", "Operating system command", "high", "Runtime\\.getRuntime\\(\\)\\.exec|new ProcessBuilder\\(|\\bos\\.(?:system|popen)\\(|subprocess\\.\\w+\\([^)\\n]{0,200}shell\\s*=\\s*True|\\b(?:shell_exec|passthru|proc_open|popen)\\s*\\(|(?<![\\w.>])(?:system|exec)\\s*\\(\\s*[\"'$]|"
                    + "child_process|\\bexecSync\\(|Process\\.Start\\(|exec\\.Command\\("),
            rule("danger", "Unsafe deserialization", "high", "new ObjectInputStream\\(|\\.readObject\\(\\)|\\bc?[Pp]ickle\\.loads?\\(|yaml\\.(?:unsafe_)?load\\((?![^)\\n]*Safe)|(?<!\\w)unserialize\\(|BinaryFormatter|LosFormatter|NetDataContractSerializer|"
                    + "TypeNameHandling\\.(?!None)\\w+|Marshal\\.load|node-serialize|enableDefaultTyping|activateDefaultTyping|new XMLDecoder\\("),
            rule("danger", "Template built from input", "high", "render_template_string\\(|Environment\\([^)]*\\)\\.from_string\\(|Velocity\\.evaluate\\(|SpelExpressionParser|\\.parseExpression\\(|(?:ejs|pug|nunjucks|Handlebars)\\.(?:render|compile|renderString)\\([^)\\n]{0,80}" + TAINTED),
            rule("danger", "File path from input", "medium", "(?:new File(?:InputStream|Reader)?|Paths\\.get|file_get_contents|fopen|readfile|sendFile|send_file|readFile(?:Sync)?|createReadStream|Path\\.Combine|File\\.(?:Read\\w+|Open)|MapPath|(?<![\\w.])open)\\s*\\([^;\\n]{0,160}" + TAINTED
                    + "|\\b(?:include|require)(?:_once)?\\s*\\(?[^;\\n]{0,80}\\$_(?:GET|POST|REQUEST|COOKIE)"),
            rule("danger", "Server-side request to a given URL", "medium", "(?:requests\\.(?:get|post|put|request)|urlopen|curl_init|curl_setopt|axios(?:\\.\\w+)?|(?<![\\w.])fetch|http\\.Get|new URL|RestTemplate\\(\\)\\.\\w+|WebRequest\\.Create|GetAsync|HttpGet)\\s*\\([^;\\n]{0,160}" + TAINTED),
            rule("danger", "Redirect to a given URL", "medium", "(?:sendRedirect|Response\\.Redirect|res\\.redirect|(?<![\\w.])redirect|redirect_to|header\\(\\s*[\"']Location)\\s*[(:][^;\\n]{0,160}" + TAINTED),
            rule("danger", "Output without escaping", "medium", "(?i)echo\\s[^;\\n]{0,120}\\$_(?:GET|POST|REQUEST|COOKIE)|<%=\\s*[^%]{0,80}(?:getParameter|Request(?:\\.|\\[|\\())|\\|\\s*safe\\b|@Html\\.Raw\\(|mark_safe\\(|th:utext|\\{!!|<%-|HttpContext\\.Current\\.Response\\.Write"),
            rule("danger", "Request validation switched off", "medium", "(?i)validateRequest\\s*=\\s*\"?false|\\[ValidateInput\\(false\\)\\]|EnableViewStateMac\\s*=\\s*\"?false|requestValidationMode=\"2|csrf\\(\\)\\.disable|csrf_exempt|csrf\\s*->\\s*csrf\\.disable|csrf\\w*::disable|skip_before_action\\s*:verify"),
            rule("danger", "Mass assignment", "medium", "Object\\.assign\\([^)\\n]{0,80}req\\.body|\\.(?:create|update|findOneAndUpdate|updateOne|save)\\([^)\\n]{0,60}req\\.body\\b|\\*\\*request\\.(?:json|form|data|get_json)|params\\.permit!|\\$request->all\\(\\)|setattr\\(\\s*\\w+\\s*,\\s*\\w+\\s*,|TryUpdateModel"),
            rule("danger", "XML parser that may load external entities", "low", "DocumentBuilderFactory\\.newInstance|SAXParserFactory\\.newInstance|XMLInputFactory\\.new|simplexml_load_(?:string|file)|LIBXML_NOENT|new XmlDocument\\(|XmlTextReader\\(|resolve_entities\\s*=\\s*True"),
            rule("danger", "Endpoint open to everyone", "info", "permitAll\\(\\)|@PermitAll|\\[AllowAnonymous\\]|AllowAny\\b|@public_endpoint|withoutMiddleware\\("),
            rule("danger", "Wide-open CORS", "low", "Access-Control-Allow-Origin[\"']?\\s*[,:=]\\s*[\"']\\*|@CrossOrigin\\s*(?:\\(\\s*\\)|\\n)|allowedOrigins\\(\\s*\"\\*\"|AllowAnyOrigin\\(|cors\\(\\s*\\)|CORS_ORIGIN_ALLOW_ALL\\s*=\\s*True|CORS_ALLOW_ALL_ORIGINS\\s*=\\s*True"),
            rule("danger", "Token or certificate check switched off", "medium", "(?i)verify(?:_signature|_aud|_exp)?[\"']?\\s*[=:]\\s*false|algorithms?[\"']?\\s*[=:]\\s*\\[?\\s*[\"']none|InsecureSkipVerify\\s*:\\s*true|rejectUnauthorized\\s*:\\s*false|ServerCertificateValidationCallback|CURLOPT_SSL_VERIFYPEER\\s*,\\s*(?:0|false)|jwt\\.decode\\([^)\\n]{0,80}$"),
            rule("danger", "Debug mode", "low", "(?m)^\\s*DEBUG\\s*=\\s*True|app\\.run\\([^)\\n]{0,80}debug\\s*=\\s*True|<compilation[^>]{0,80}debug=\"true\"|customErrors\\s+mode=\"Off\"|display_errors[\"']?\\s*,\\s*(?:1|true|[\"']on)|APP_DEBUG\\s*=\\s*true"),
            rule("danger", "Weak randomness or hash near a secret", "low", "(?i)(?:token|password|passwd|secret|reset|otp|session)[^;\\n]{0,80}(?:Math\\.random\\(|\\bmd5\\(|\\bsha1\\(|mt_rand\\(|\\brand\\(|new Random\\(|random\\.(?:random|randint|choice)\\(|MessageDigest\\.getInstance\\(\"(?:MD5|SHA-?1))"));

    private record RouteRule(Set<String> langs, Pattern p, int method, int path) {}

    private static final List<RouteRule> ROUTES = List.of(
            route("java kotlin", "@(Get|Post|Put|Patch|Delete|Request)Mapping\\s*\\((?:[^()]{0,80}?(?:value|path)\\s*=\\s*)?\\{?\\s*\"([^\"]{1,200})\"", 1, 2),
            route("java kotlin", "@(Path)\\(\\s*\"([^\"]{1,200})\"", 0, 2),
            route("java kotlin", "@WebServlet\\((?:[^()]{0,80}?(?:value|urlPatterns)\\s*=\\s*)?\\{?\\s*()\"([^\"]{1,200})\"", 0, 2),
            route("js ts", "\\b(?:app|router|server|api|route|routes|r|fastify)\\.(get|post|put|patch|delete|all)\\(\\s*[\"'`](/[^\"'`\\s]{0,200})[\"'`]\\s*,", 1, 2),
            route("python", "@[\\w.]{1,60}\\.(route|get|post|put|patch|delete)\\(\\s*[rf]?[\"']([^\"'\\n]{1,200})[\"']", 1, 2),
            route("python", "(?m)^\\s*(?:re_)?(path|url)\\(\\s*r?[\"']\\^?([^\"'\\n]{1,200})\\$?[\"']\\s*,", 0, 2),
            route("php", "\\bRoute::(get|post|put|patch|delete|any|match|resource|apiResource)\\(\\s*(?:\\[[^\\]]{0,80}\\]\\s*,\\s*)?[\"']([^\"']{1,200})[\"']", 1, 2),
            route("php", "\\$(?:app|router|r|group)->(get|post|put|patch|delete|any|map)\\(\\s*[\"'](/[^\"']{0,200})[\"']", 1, 2),
            route("ruby", "(?m)^\\s*(get|post|put|patch|delete|match)\\s+[\"']([^\"']{1,200})[\"']", 1, 2),
            route("csharp", "\\[Http(Get|Post|Put|Patch|Delete)\\(\\s*\"([^\"]{1,200})\"", 1, 2),
            route("csharp", "\\[(Route)\\(\\s*\"([^\"]{1,200})\"", 0, 2),
            route("csharp", "\\.Map(Get|Post|Put|Patch|Delete)\\(\\s*\"([^\"]{1,200})\"", 1, 2),
            route("go", "\\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\\(\\s*\"(/[^\"]{0,200})\"", 1, 2));
    private static final Pattern CLASS_PREFIX = Pattern.compile("@RequestMapping\\s*\\((?:[^()]{0,80}?(?:value|path)\\s*=\\s*)?\\{?\\s*\"([^\"]{1,200})\"[^)]{0,200}\\)(?:\\s*@\\w+(?:\\([^)]{0,200}\\))?)*\\s*(?:public\\s+|final\\s+|abstract\\s+)*class\\b");
    private static final Pattern CSHARP_PREFIX = Pattern.compile("\\[Route\\(\\s*\"([^\"]{1,200})\"\\s*\\)\\](?:\\s*\\[[^\\]\\n]{0,200}\\])*\\s*(?:public\\s+|sealed\\s+|partial\\s+|abstract\\s+)*class\\s+(\\w+)");
    private static final Set<String> MARKUP = Set.of("html", "jsp", "php", "aspx", "vue", "erb");

    private CodeAnalyzer() {}

    private static Rule rule(String type, String title, String severity, String re) {
        return new Rule(type, title, severity, Pattern.compile(re));
    }

    private static RouteRule route(String langs, String re, int method, int path) {
        return new RouteRule(Set.of(langs.split(" ")), Pattern.compile(re), method, path);
    }

    static boolean library(String name) {
        return LIBRARY.matcher(name).matches();
    }

    // ------------------------------------------------------------------ analysis

    /** Collects hits of one file, without repeating the same thing. */
    private static final class Out {
        final CodeFile f;
        final List<CodeHit> hits = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        final java.util.Map<String, Integer> perTitle = new java.util.HashMap<>();

        Out(CodeFile f) {
            this.f = f;
        }

        void add(String type, String title, String severity, int from, int to, String value, String method, List<String> params) {
            if (hits.size() >= MAX_HITS || !seen.add(type + "\n" + title + "\n" + method + "\n" + value)) return;
            if (!type.equals("route") && perTitle.merge(title, 1, Integer::sum) > MAX_PER_KIND) return;
            hits.add(new CodeHit(type, title, severity, f.id, f.name, f.line(from), f.column(from), f.line(to), f.column(to), Secrets.mask(Text.truncate(f.around(from, to, 60, 140), 420)), f.match(from, to), value, method, params == null ? List.of() : params));
        }
    }

    static List<CodeHit> analyse(CodeFile f) {
        Out out = new Out(f);
        String t = f.text;
        boolean client = f.source != CodeFile.Source.FOLDER, script = f.lang.equals("js") || f.lang.equals("ts");
        if (client || script || MARKUP.contains(f.lang)) {
            paths(out, t, client);
            if (!f.library) sinks(out, t);
        }
        if (MARKUP.contains(f.lang)) html(out, t);
        if (!client) server(out, t);
        secrets(out, t);
        if (!f.library) {
            each(ACCESS, t, m -> out.add("access", "Access decision in the code", "info", m.start(), m.end(), f.around(m.start(), m.end(), 20, 40), null, null));
            each(COMMENT, t, m -> out.add("comment", "Telling comment", "info", m.start(), m.end(), Text.truncate(m.group().replaceAll("\\s+", " ").trim(), 240), null, null));
        }
        each(SOURCE_MAP, t, m -> out.add("sourcemap", "Source map", "low", m.start(), Math.min(m.end(), m.start() + 120), Text.truncate(m.group(1), 300), null, null));
        return List.copyOf(out.hits);
    }

    private static void each(Pattern p, String t, java.util.function.Consumer<Matcher> c) {
        Matcher m = p.matcher(t);
        while (m.find()) c.accept(m);
    }

    private static void secrets(Out out, String t) {
        for (Secrets.Kind k : Secrets.KINDS) each(k.pattern(), t, m -> out.add("secret", k.title(), k.severity(), m.start(), m.end(), m.group(), null, null));
        each(Secrets.NAMED, t, m -> {
            if (Secrets.plausible(m.group(2))) out.add("secret", "Value named " + m.group(1), "medium", m.start(), m.end(), m.group(2), null, null);
        });
    }

    private static void sinks(Out out, String t) {
        for (Rule r : SINKS) {
            each(r.p, t, m -> {
                int a = Math.max(0, m.start() - 300), b = Math.min(t.length(), m.end() + 200);
                boolean tainted = r.type.equals("sink") && TAINT.matcher(t.substring(a, b)).find();
                out.add(r.type, r.title + (tainted ? ", URL data nearby" : ""), tainted ? "medium" : r.severity, m.start(), m.end(), out.f.around(m.start(), m.end(), 30, 90), null, null);
            });
        }
        each(MESSAGE, t, m -> {
            boolean checked = t.substring(m.start(), Math.min(t.length(), m.end() + 500)).contains(".origin");
            if (!checked) out.add("message", "Message handler without an origin check nearby", "medium", m.start(), m.end(), out.f.around(m.start(), m.end(), 10, 160), null, null);
        });
    }

    // ------------------------------------------------------------------ routes in client code

    private static void paths(Out out, String t, boolean client) {
        Matcher m = PATH.matcher(t), c = CONCAT.matcher(t);
        int from = 0;
        while (m.find(from)) {
            from = m.end();
            String v = m.group(2);
            int end = m.end();
            // "/a/" + id + "/b"  and the same through concat()
            boolean concat = false;
            for (int i = 0; i < 6 && (v.matches(".*[/=]") || i > 0) && c.find(end) && c.start() == end; i++) {
                String joint = t.substring(end, c.start(1));
                concat |= joint.contains("concat(");
                if (joint.contains(",") && !concat) break;   // an argument list, not a concatenation
                v += "{" + variable(c.group(1)) + "}" + Text.nz(c.group(3));
                from = end = c.end();
            }
            // attributes of tags are read by html()
            if (MARKUP.contains(out.f.lang) && t.substring(Math.max(0, m.start() - 24), m.start()).matches("(?is).*\\b(action|href|src|formaction)\\s*=\\s*")) continue;
            route(out, t, m.start(2), end, v, client);
        }
    }

    /** End of the call or object literal that {@code from} is in, so that the next call's arguments are not mixed up with this one's. */
    private static int callEnd(String t, int from) {
        int depth = 0, max = Math.min(t.length(), from + 500), open = 0;
        for (int i = from; i < max; i++) {
            char ch = t.charAt(i);
            if (ch == '(' || ch == '{' || ch == '[') depth++;
            else if ((ch == ')' || ch == '}' || ch == ']') && --depth < 0 && (ch == ')' || ++open > 1)) return i;
            else if (ch == ';' && depth <= 0) return i;
            if (depth < 0) depth = 0;
        }
        return max;
    }

    private static String variable(String expr) {
        String s = expr.replaceAll("[()\\]]+$", "").replaceAll(".*[.(\\[]", "").replaceAll("[^\\w]", "");
        return s.isEmpty() || s.length() < 2 || s.matches("\\d+") ? "id" : s;
    }

    private static void route(Out out, String t, int start, int end, String raw, boolean client) {
        String v = replaceExpressions(raw);
        if (v.matches("(?i)^\\{[^}]*\\}/.*")) v = v.substring(v.indexOf('/'));   // `${API_BASE}/users`
        String host = null;
        if (v.matches("(?i)^(https?:|wss?:)?//.*")) {
            Matcher h = Pattern.compile("(?i)^(?:(https?|wss?):)?//([\\w.-]+(?::\\d+)?)(.*)$").matcher(v);
            if (!h.matches() || !h.group(2).contains(".") && !h.group(2).startsWith("localhost")) return;
            host = h.group(2).toLowerCase(Locale.ROOT);
            if (NOT_A_SITE.matcher(host).matches()) return;
            String own = out.f.origin == null ? null : out.f.origin.replaceFirst("^\\w+://", "");
            if (!host.equals(own)) {
                out.add("host", "Another host", "info", start, end, host + (h.group(3).length() > 1 ? Text.truncate(h.group(3), 160) : ""), null, null);
                return;
            }
            v = h.group(3).isEmpty() ? "/" : h.group(3);
        }
        if (SCRIPT_FILE.matcher(v).matches()) {
            if (client) out.add("script", "Script", "info", start, end, v, null, null);
            return;
        }
        if (STATIC_FILE.matcher(v).matches() || !v.startsWith("/") && !v.matches("[\\w.-]+(/.*|\\.\\w+(\\?.*)?)")) return;
        if (!v.startsWith("/")) v = "/" + v.replaceFirst("^(\\./)+", "");
        // regular expressions, dates, MIME-like and glob strings are not routes
        if (v.length() < 3 || v.matches(".*[\\\\^|*;()\\[\\]].*|.*//.*|/[^A-Za-z{]*") || v.matches("/[gimsuy]{1,3}")) return;
        String before = t.substring(Math.max(0, start - 60), Math.max(0, start - 1));
        int stop = callEnd(t, end);
        String after = t.substring(Math.min(end, stop), stop);
        String method = null;
        Matcher x = CALL_BEFORE.matcher(before);
        if (x.find()) method = x.group(1);
        else if ((x = XHR_BEFORE.matcher(before)).find()) method = x.group(1);
        else if (before.matches("(?is).*(new\\s+WebSocket\\(\\s*)$")) method = "WS";
        else if (before.matches("(?is).*(fetch|ajax|request|axios|url[\"']?\\s*:|path[\"']?\\s*:|endpoint[\"']?\\s*:)\\W*$")) {
            String near = after.substring(0, Math.min(after.length(), 300));
            Matcher n = METHOD_NEAR.matcher(near);
            if (n.find()) method = n.group(1);
            else if (before.matches("(?s).*fetch\\W*$")) method = "GET";
            else if ((n = METHOD_NEAR.matcher(t.substring(Math.max(0, start - 160), start))).find()) method = n.group(1);
        }
        Set<String> params = new LinkedHashSet<>();
        int q = v.indexOf('?');
        if (q >= 0) {
            for (String p : v.substring(q + 1).split("[&#]")) if (p.matches("[\\w.\\[\\]$-]{1,60}(=.*)?")) params.add(p.replaceFirst("=.*", ""));
            v = v.substring(0, q);
        }
        if (method != null) {
            Matcher o = OBJECT_NEAR.matcher(after);
            if (o.find() && o.start() < 200) {
                Matcher k = KEY.matcher(o.group(1).replaceAll(":[^,]*", ":"));
                while (k.find() && params.size() < 30) if (!k.group(1).matches("(?i)headers|method|body|credentials|mode|signal|cache|params|data|timeout")) params.add(k.group(1));
            }
            method = method.toUpperCase(Locale.ROOT);
        }
        v = v.replaceFirst("#.*", "");
        if (v.length() < 2) return;
        out.add("route", "Route", "info", start, end, v, method, List.copyOf(params));
    }

    /** Turns `${encodeURIComponent(e.userId)}` into {userId}. */
    static String replaceExpressions(String v) {
        Matcher m = Pattern.compile("\\$\\{([^}`]{0,120})\\}").matcher(v);
        return m.replaceAll(x -> Matcher.quoteReplacement("{" + variable(x.group(1)) + "}"));
    }

    private static void html(Out out, String t) {
        List<String> fields = new ArrayList<>();
        each(HTML_LINK, t, m -> {
            String tag = m.group(1).toLowerCase(Locale.ROOT), href = null, method = null;
            Matcher a = ATTRIBUTE.matcher(m.group(2));
            while (a.find()) {
                String val = a.group(2) != null ? a.group(2) : a.group(3) != null ? a.group(3) : a.group(4);
                if (a.group(1).equalsIgnoreCase("method")) method = val.toUpperCase(Locale.ROOT);
                else if (href == null) href = val.replace("&amp;", "&").trim();
            }
            if (href == null || href.isEmpty() || href.matches("(?i)(#|javascript:|mailto:|tel:|data:|<%|\\{\\{|<\\?).*") || tag.equals("link")) return;
            if (tag.equals("script")) {
                out.add("script", "Script", "info", m.start(), m.end(), href, null, null);
                return;
            }
            fields.clear();
            if (tag.equals("form")) {
                int close = t.toLowerCase(Locale.ROOT).indexOf("</form", m.end());
                Matcher n = FIELD_NAME.matcher(t.substring(m.end(), Math.min(t.length(), close < 0 ? m.end() + 4000 : Math.min(close, m.end() + 20_000))));
                while (n.find() && fields.size() < 30) if (!fields.contains(n.group(1))) fields.add(n.group(1));
            }
            String v = href.replaceFirst("#.*", "");
            int q = v.indexOf('?');
            Set<String> ps = new LinkedHashSet<>(fields);
            if (q >= 0) {
                for (String p : v.substring(q + 1).split("&")) if (p.matches("[\\w.\\[\\]$-]{1,60}(=.*)?")) ps.add(p.replaceFirst("=.*", ""));
                v = v.substring(0, q);
            }
            String own = out.f.origin;
            if (v.matches("(?i)^(https?:)?//.*")) {
                String full = v.startsWith("//") && own != null ? own.replaceFirst("//.*", "") + v : v;
                if (own == null || !full.toLowerCase(Locale.ROOT).startsWith(own.toLowerCase(Locale.ROOT) + "/")) return;
                v = full.substring(own.length());
            } else if (!v.startsWith("/")) {
                v = resolve(out.f, v);
            }
            if (v.length() < 2 || STATIC_FILE.matcher(v).matches() && !v.matches("(?i).*\\.html?$") || v.matches(".*[<>{}\\s].*")) return;
            out.add("route", tag.equals("form") ? "Form" : "Link", "info", m.start(), m.end(), v, tag.equals("form") ? method == null ? "GET" : method : "GET", List.copyOf(ps));
        });
    }

    /** Resolves a relative link against the page it was found on. */
    private static String resolve(CodeFile f, String v) {
        String base = f.origin == null ? "/" + f.name.replace('\\', '/') : f.name.substring(Math.min(f.name.length(), f.origin.length())).replaceFirst("[?#].*", "");
        if (v.isEmpty()) return base.isEmpty() ? "/" : base;
        try {
            return java.net.URI.create("http://x" + (base.startsWith("/") ? base : "/" + base)).resolve(v).getRawPath();
        } catch (IllegalArgumentException e) {
            return "/" + v;
        }
    }

    // ------------------------------------------------------------------ server code

    private static void server(Out out, String t) {
        CodeFile f = out.f;
        for (Rule r : DANGERS) {
            each(r.p, t, m -> {
                boolean near = Pattern.compile(TAINTED).matcher(t.substring(Math.max(0, m.start() - 400), Math.min(t.length(), m.end() + 200))).find();
                String sev = !near && r.severity.equals("high") ? "medium" : r.severity;
                out.add("danger", r.title, sev, m.start(), m.end(), "line " + f.line(m.start()) + ": " + f.around(m.start(), m.end(), 20, 60), null, null);
            });
        }
        String prefix = "";
        Matcher cp = (f.lang.equals("csharp") ? CSHARP_PREFIX : CLASS_PREFIX).matcher(t);
        int classAt = -1;
        if ((f.lang.equals("java") || f.lang.equals("kotlin") || f.lang.equals("csharp")) && cp.find()) {
            prefix = cp.group(1);
            classAt = cp.start();
            if (f.lang.equals("csharp")) prefix = prefix.replace("[controller]", cp.group(2).replaceFirst("Controller$", ""));
        }
        for (RouteRule r : ROUTES) {
            if (!r.langs.contains(f.lang)) continue;
            Matcher m = r.p.matcher(t);
            while (m.find()) {
                if (m.start() == classAt) continue;
                String method = r.method == 0 ? null : m.group(r.method).toUpperCase(Locale.ROOT);
                if (method != null && !method.matches("GET|POST|PUT|PATCH|DELETE")) method = null;
                String line = t.substring(m.start(), Math.min(t.length(), m.end() + 160));
                Matcher ms = Pattern.compile("(?i)methods?\\s*[=:]\\s*[\\[{(]?\\s*(?:RequestMethod\\.)?[\"']?(GET|POST|PUT|PATCH|DELETE)").matcher(line);
                if (method == null && ms.find()) method = ms.group(1).toUpperCase(Locale.ROOT);
                out.add("route", "Route in the source", "info", m.start(), m.end(), join(prefix, m.group(r.path)), method, null);
            }
        }
        // the file itself is the route
        if (Set.of("jsp", "aspx", "php").contains(f.lang) && f.name.matches("(?i).*\\.(jspx?|aspx|ashx|asmx|asp|php)") && !f.name.matches("(?i).*(/|^)(includes?|vendor|lib|config|templates?|views|WEB-INF|layouts?|partials?)/.*")) {
            Set<String> ps = new LinkedHashSet<>();
            each(Pattern.compile("(?:\\$_(?:GET|POST|REQUEST)\\[\\s*[\"']|getParameter\\(\\s*\"|Request(?:\\.(?:QueryString|Form|Params))?\\[\\s*\")([\\w.-]{1,60})"), t, m -> ps.add(m.group(1)));
            out.add("route", "Page in the source", "info", 0, 0, "/" + f.name.replaceFirst("(?i)^(src/main/webapp|webapp|public|www|wwwroot|htdocs|web|public_html)/", ""), null, List.copyOf(ps));
        }
    }

    private static String join(String prefix, String path) {
        String p = (prefix.isEmpty() ? "" : "/" + prefix) + "/" + path;
        return p.replaceAll("<(?:\\w+:)?(\\w+)>", "{$1}").replaceAll("\\(\\?P<(\\w+)>[^)]*\\)", "{$1}").replaceAll("\\{(\\w+)[:?][^}]*\\}", "{$1}").replaceAll(":(\\w+)", "{$1}")
                .replaceAll("[$^]+$", "").replaceAll("/{2,}", "/").replaceAll("(?<=.)/$", "");
    }

    static String language(String name) {
        String n = name.toLowerCase(Locale.ROOT).replaceFirst("[?#].*", "");
        String ext = n.substring(n.lastIndexOf('.') + 1);
        return switch (ext) {
            case "js", "mjs", "cjs", "jsx" -> "js";
            case "ts", "tsx" -> "ts";
            case "vue", "svelte" -> "vue";
            case "java" -> "java";
            case "kt", "kts", "scala", "groovy" -> "kotlin";
            case "py" -> "python";
            case "php", "phtml", "inc" -> "php";
            case "rb" -> "ruby";
            case "erb" -> "erb";
            case "cs" -> "csharp";
            case "cshtml", "aspx", "ascx", "ashx", "asmx", "master", "asp" -> "aspx";
            case "jsp", "jspx", "jspf", "ftl", "vm" -> "jsp";
            case "go" -> "go";
            case "html", "htm", "ejs", "hbs", "twig", "jinja", "j2", "tpl" -> "html";
            case "xml", "yml", "yaml", "json", "properties", "config", "toml", "ini", "conf", "gradle", "tf" -> "config";
            case "sql", "graphql", "gql", "proto", "sh", "ps1", "pl", "rs", "c", "cc", "cpp", "h", "ex", "exs", "swift", "dart" -> ext;
            default -> null;
        };
    }
}
