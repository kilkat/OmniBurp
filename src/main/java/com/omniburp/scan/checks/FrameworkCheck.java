package com.omniburp.scan.checks;

import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Framework / language specific exposures: passive technology fingerprint per origin, then probes for
 * well-known debug, management and metadata endpoints (Spring Boot Actuator, .git, .env, GraphQL
 * introspection, Werkzeug console, Laravel Ignition, ELMAH, phpinfo, …) and verbose error pages.
 */
public class FrameworkCheck implements ScanCheck {
    private record Probe(String tech, String method, String path, String body, Pattern match, String severity, String title, String detail) {}

    private static final String INTROSPECTION = "{\"query\":\"query IntrospectionQuery{__schema{queryType{name} types{name kind}}}\"}";

    private static final List<Probe> PROBES = List.of(
            new Probe("Spring Boot", "GET", "/actuator", null, Pattern.compile("\"_links\"\\s*:"), "medium", "Spring Boot Actuator index exposed",
                    "The actuator index lists management endpoints (env, heapdump, mappings, …)."),
            new Probe("Spring Boot", "GET", "/actuator/env", null, Pattern.compile("\"(activeProfiles|propertySources)\""), "high", "Spring Boot Actuator /env exposed",
                    "Environment and configuration properties are readable; secrets are often only partially masked and env can sometimes be modified."),
            new Probe("Spring Boot", "GET", "/actuator/mappings", null, Pattern.compile("\"(dispatcherServlets|mappings)\""), "medium", "Spring Boot Actuator /mappings exposed",
                    "All request mappings (including hidden endpoints) are listed."),
            new Probe("Spring Boot", "GET", "/actuator/configprops", null, Pattern.compile("\"contexts\"\\s*:"), "high", "Spring Boot Actuator /configprops exposed",
                    "Configuration properties are readable."),
            new Probe("Jolokia", "GET", "/jolokia", null, Pattern.compile("\"agent\"\\s*:|\"protocol\"\\s*:\\s*\"\\d"), "high", "Jolokia JMX bridge exposed",
                    "JMX over HTTP often allows reading secrets and executing MBean operations."),
            new Probe("Git", "GET", "/.git/HEAD", null, Pattern.compile("^ref: refs/"), "high", "Git repository exposed (.git)",
                    "The .git directory is served; source code and history (including secrets) can be downloaded with git-dumper."),
            new Probe("Config", "GET", "/.env", null, Pattern.compile("(?m)^(APP_KEY|APP_SECRET|DB_PASSWORD|DATABASE_URL|SECRET_KEY|AWS_SECRET_ACCESS_KEY|MAIL_PASSWORD)\\s*="), "high",
                    "Environment file exposed (.env)", "The .env file with application secrets is served."),
            new Probe("GraphQL", "POST", "/graphql", INTROSPECTION, Pattern.compile("\"__schema\"\\s*:"), "medium", "GraphQL introspection enabled",
                    "The full schema (types, queries, mutations) can be dumped; use it to find hidden or unprotected operations."),
            new Probe("GraphQL", "POST", "/api/graphql", INTROSPECTION, Pattern.compile("\"__schema\"\\s*:"), "medium", "GraphQL introspection enabled",
                    "The full schema (types, queries, mutations) can be dumped."),
            new Probe("OpenAPI", "GET", "/v3/api-docs", null, Pattern.compile("\"openapi\"\\s*:"), "info", "OpenAPI specification exposed",
                    "Import it to discover endpoints that were not browsed."),
            new Probe("OpenAPI", "GET", "/v2/api-docs", null, Pattern.compile("\"swagger\"\\s*:"), "info", "Swagger specification exposed",
                    "Import it to discover endpoints that were not browsed."),
            new Probe("OpenAPI", "GET", "/swagger.json", null, Pattern.compile("\"(swagger|openapi)\"\\s*:"), "info", "Swagger specification exposed",
                    "Import it to discover endpoints that were not browsed."),
            new Probe("OpenAPI", "GET", "/openapi.json", null, Pattern.compile("\"openapi\"\\s*:"), "info", "OpenAPI specification exposed",
                    "Import it to discover endpoints that were not browsed."),
            new Probe("Flask / Werkzeug", "GET", "/console", null, Pattern.compile("Werkzeug Debugger|__debugger__"), "high", "Werkzeug debug console exposed",
                    "The interactive debugger allows Python code execution (PIN may be derivable)."),
            new Probe("Laravel", "GET", "/_ignition/health-check", null, Pattern.compile("\"can_execute_commands\""), "high", "Laravel Ignition exposed",
                    "Debug mode with Ignition (CVE-2021-3129 allows RCE on vulnerable versions)."),
            new Probe("ASP.NET", "GET", "/elmah.axd", null, Pattern.compile("Error Log for"), "high", "ELMAH error log exposed",
                    "Error logs frequently contain session cookies and stack traces."),
            new Probe("ASP.NET", "GET", "/trace.axd", null, Pattern.compile("Application Trace"), "medium", "ASP.NET trace.axd exposed",
                    "Request traces with headers and session data are readable."),
            new Probe("PHP", "GET", "/phpinfo.php", null, Pattern.compile("phpinfo\\(\\)|<title>PHP \\d"), "medium", "phpinfo() exposed",
                    "Full PHP configuration, paths and environment variables are disclosed."),
            new Probe("Apache httpd", "GET", "/server-status", null, Pattern.compile("Apache Server Status"), "medium", "Apache server-status exposed",
                    "Live requests (URLs, client IPs) are disclosed."),
            new Probe("Ruby on Rails", "GET", "/rails/info/properties", null, Pattern.compile("Rails version"), "medium", "Rails info page exposed",
                    "Development info page is reachable."),
            new Probe("Go", "GET", "/debug/pprof/", null, Pattern.compile("Types of profiles available"), "medium", "Go pprof exposed",
                    "Profiling endpoints leak memory contents and can be abused for DoS."),
            new Probe("H2", "GET", "/h2-console", null, Pattern.compile("(?i)h2 console|h2-console"), "high", "H2 database console exposed",
                    "The H2 web console can lead to RCE via JDBC URLs."),
            new Probe("WordPress", "GET", "/wp-json/wp/v2/users", null, Pattern.compile("\"slug\"\\s*:.*\"avatar_urls\""), "medium", "WordPress user enumeration",
                    "Usernames are listed by the REST API."),
            new Probe("Prometheus", "GET", "/metrics", null, Pattern.compile("(?m)^# (HELP|TYPE) \\w+"), "low", "Prometheus metrics exposed",
                    "Internal metrics are public."),
            new Probe("macOS", "GET", "/.DS_Store", null, Pattern.compile("Bud1"), "low", ".DS_Store exposed", "Directory listing of the web root can be reconstructed."));

    private static final List<Pattern> DEBUG_PAGES = List.of(
            Pattern.compile("You're seeing this error because you have <code>DEBUG = True</code>"),
            Pattern.compile("Whoops, looks like something went wrong|Whoops\\\\Exception"),
            Pattern.compile("Werkzeug Debugger"),
            Pattern.compile("Server Error in '/' Application"));

    @Override
    public String id() {
        return "framework";
    }

    @Override
    public String name() {
        return "Framework exposure & fingerprint";
    }

    @Override
    public String category() {
        return "Framework / misconfiguration";
    }

    @Override
    public String description() {
        return "Fingerprints Spring, Express, Django, Laravel, Rails, ASP.NET, … per origin, then probes 25 framework-specific debug / management "
                + "/ metadata endpoints and verbose error pages (soft-404 aware). Runs once per origin.";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.bool("probes", "Probe well-known endpoints", true, null),
                OptionSpec.bool("errors", "Provoke verbose errors", true, "Sends malformed JSON to JSON endpoints and requests a random path"));
    }

    @Override
    public void run(ScanContext ctx) {
        Map<String, List<Endpoint>> byOrigin = new LinkedHashMap<>();
        for (Endpoint e : ctx.targets()) byOrigin.computeIfAbsent(e.origin, k -> new ArrayList<>()).add(e);
        Map<String, Map<String, String>> fp = Fingerprint.byOrigin(ctx.targets());
        for (var entry : byOrigin.entrySet()) {
            if (ctx.cancelled()) return;
            String origin = entry.getKey();
            Endpoint carrier = entry.getValue().get(0);
            Map<String, String> techs = fp.getOrDefault(origin, Map.of());
            if (!techs.isEmpty()) {
                StringBuilder sb = new StringBuilder();
                techs.forEach((t, ev) -> sb.append(t).append(" — ").append(ev).append('\n'));
                ctx.finding(Finding.of("info", "Technology fingerprint: " + String.join(", ", techs.keySet())).endpoint(carrier)
                        .confidence("firm").evidence(sb.toString().trim())
                        .detail("Detected from captured headers, cookies and bodies. The Nuclei check can use these as tags.")
                        .extra("origin", origin).extra("techs", String.join(",", techs.keySet())));
            }
            Exchange notFound = ctx.send(carrier, request(carrier, "GET", "/ob-" + Probes.letters(10), null));
            if (ctx.optBool("probes", true)) {
                for (Probe p : PROBES) {
                    if (ctx.cancelled()) return;
                    Exchange x = ctx.send(carrier, request(carrier, p.method, p.path, p.body));
                    if (!x.ok() || x.status() >= 400 || x.status() < 200) continue;
                    if (!p.match.matcher(x.body()).find()) continue;
                    if (notFound.ok() && notFound.status() == x.status() && Probes.similarity(notFound, x) > 0.9) continue;
                    ctx.finding(Finding.of(p.severity, p.title).endpoint(carrier).at("path", p.path).confidence("firm")
                            .evidence(Probes.snippet(x.body(), 0, Math.min(x.body().length(), 200)))
                            .detail(p.detail + " (" + p.tech + ")")
                            .remediation("Disable or restrict debug / management endpoints in production (bind to localhost, require "
                                    + "authentication, or remove them from the deployment).")
                            .extra("url", origin + p.path)
                            .exchange(x));
                }
            }
            if (ctx.optBool("errors", true)) errors(ctx, entry.getValue(), carrier, notFound);
            ctx.progress();
        }
    }

    private void errors(ScanContext ctx, List<Endpoint> eps, Endpoint carrier, Exchange notFound) {
        if (notFound.ok()) {
            for (Pattern p : DEBUG_PAGES) {
                if (p.matcher(notFound.body()).find()) {
                    ctx.finding(Finding.of("medium", "Framework debug mode enabled").endpoint(carrier).confidence("firm")
                            .evidence(Probes.snippet(notFound.body(), 0, 200))
                            .detail("Error pages show the framework's debug view (settings, routes, source excerpts).")
                            .remediation("Disable debug mode in production.").exchange(notFound));
                    return;
                }
            }
        }
        for (Endpoint e : eps) {
            if (ctx.cancelled() || !Probes.jsonBody(e)) continue;
            RawRequest r = RawRequest.parse(e.latest().request);
            r.body = "{\"ob\":";
            Exchange x = ctx.send(e, r);
            String m = x.ok() ? Probes.newMatch(Probes.STACK_TRACES, x.body(), null) : null;
            if (m != null) {
                ctx.finding(Finding.of("low", "Stack trace disclosed on malformed input").endpoint(e).at("body", r.body).confidence("firm")
                        .evidence(m)
                        .detail("Malformed JSON produced an error page with a stack trace, revealing framework, library versions and code paths.")
                        .remediation("Return generic error messages; log details server-side only.")
                        .exchange(x));
                return;
            }
        }
    }

    private static RawRequest request(Endpoint carrier, String method, String path, String body) {
        RawRequest base = RawRequest.parse(carrier.latest().request);
        RawRequest r = new RawRequest();
        r.method = method;
        r.target = path;
        for (var h : base.headers) {
            String n = h.name.toLowerCase();
            if (n.equals("content-length") || n.equals("content-type") || n.equals("accept-encoding")) continue;
            if (n.equals("upgrade") || n.startsWith("sec-websocket") || n.startsWith("x-omniburp")) continue;   // WebSocket carrier
            r.headers.add(new com.omniburp.model.Header(h.name, h.value));
        }
        if (body != null) {
            r.body = body;
            r.setHeader("Content-Type", "application/json");
        }
        if (Text.blank(r.header("Accept"))) r.setHeader("Accept", "*/*");
        return r;
    }
}
