package com.omniburp.scan.checks;

import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Passive technology fingerprinting from captured headers, cookies and bodies. Also maps techs to nuclei tags. */
public final class Fingerprint {
    private record Rule(String tech, String where, Pattern pattern, String tags) {}

    private static final List<Rule> RULES = List.of(
            new Rule("Spring Boot", "body", Pattern.compile("Whitelabel Error Page|\"_links\"\\s*:\\s*\\{\\s*\"self\"\\s*:\\s*\\{\\s*\"href\"\\s*:\\s*\"[^\"]*/actuator"), "springboot,spring,java"),
            new Rule("Spring", "header", Pattern.compile("(?i)^x-application-context:"), "spring,java"),
            new Rule("Java", "cookie", Pattern.compile("(?i)^jsessionid$"), "java,tomcat"),
            new Rule("Apache Tomcat", "header", Pattern.compile("(?i)^server:.*(tomcat|coyote)"), "tomcat,java"),
            new Rule("PHP", "cookie", Pattern.compile("(?i)^phpsessid$"), "php"),
            new Rule("PHP", "header", Pattern.compile("(?i)^x-powered-by:.*php"), "php"),
            new Rule("Laravel", "cookie", Pattern.compile("(?i)^(laravel_session|xsrf-token)$"), "laravel,php"),
            new Rule("ASP.NET", "header", Pattern.compile("(?i)^(x-aspnet-version|x-aspnetmvc-version|x-powered-by:.*asp\\.net)"), "aspnet,iis,microsoft"),
            new Rule("ASP.NET", "cookie", Pattern.compile("(?i)^(asp\\.net_sessionid|\\.aspnetcore\\..*|\\.aspxauth)$"), "aspnet,microsoft"),
            new Rule("IIS", "header", Pattern.compile("(?i)^server:.*microsoft-iis"), "iis,microsoft"),
            new Rule("Express (Node.js)", "header", Pattern.compile("(?i)^x-powered-by:\\s*express"), "express,nodejs"),
            new Rule("Node.js", "cookie", Pattern.compile("(?i)^connect\\.sid$"), "nodejs,express"),
            new Rule("Next.js", "body", Pattern.compile("__NEXT_DATA__|/_next/static/"), "nextjs,nodejs"),
            new Rule("Next.js", "header", Pattern.compile("(?i)^x-powered-by:\\s*next\\.js"), "nextjs,nodejs"),
            new Rule("Django", "cookie", Pattern.compile("(?i)^(csrftoken|django_language)$"), "django,python"),
            new Rule("Flask / Werkzeug", "header", Pattern.compile("(?i)^server:.*werkzeug"), "flask,werkzeug,python"),
            new Rule("Python", "header", Pattern.compile("(?i)^server:.*(python|gunicorn|uvicorn|waitress)"), "python"),
            new Rule("Ruby on Rails", "cookie", Pattern.compile("(?i)^_[a-z0-9_]+_session$"), "rails,ruby"),
            new Rule("Ruby on Rails", "header", Pattern.compile("(?i)^x-runtime:"), "rails,ruby"),
            new Rule("WordPress", "body", Pattern.compile("/wp-content/|/wp-includes/"), "wordpress,wp-plugin"),
            new Rule("GraphQL", "body", Pattern.compile("\"__typename\"|\"data\"\\s*:\\s*\\{\\s*\"__schema\""), "graphql"),
            new Rule("nginx", "header", Pattern.compile("(?i)^server:\\s*nginx"), "nginx"),
            new Rule("Apache httpd", "header", Pattern.compile("(?i)^server:\\s*apache"), "apache"),
            new Rule("Go", "body", Pattern.compile("^404 page not found\\s*$"), "go"));

    private Fingerprint() {}

    /** Technologies (with evidence) seen for each origin among {@code eps}. */
    public static Map<String, Map<String, String>> byOrigin(List<Endpoint> eps) {
        Map<String, Map<String, String>> out = new LinkedHashMap<>();
        for (Endpoint e : eps) {
            Map<String, String> techs = out.computeIfAbsent(e.origin, k -> new LinkedHashMap<>());
            for (Endpoint.Sample s : e.samples) analyse(s.request, s.response, techs);
        }
        return out;
    }

    public static void analyse(String rawRequest, String rawResponse, Map<String, String> techs) {
        RawRequest req = RawRequest.parse(rawRequest);
        RawResponse resp = parseResponse(rawResponse);
        List<String> headers = new ArrayList<>();
        resp.headers.forEach(h -> headers.add(h.name + ": " + h.value));
        Set<String> cookies = new LinkedHashSet<>(req.cookies().keySet());
        resp.headers.stream().filter(h -> h.name.equalsIgnoreCase("Set-Cookie"))
                .forEach(h -> cookies.add(h.value.split("=", 2)[0].trim()));
        for (Rule r : RULES) {
            if (techs.containsKey(r.tech)) continue;
            String hit = switch (r.where) {
                case "header" -> headers.stream().filter(h -> r.pattern.matcher(h).find()).findFirst().orElse(null);
                case "cookie" -> cookies.stream().filter(c -> r.pattern.matcher(c).find()).map(c -> "cookie " + c).findFirst().orElse(null);
                default -> r.pattern.matcher(Text.nz(resp.body)).find() ? "response body" : null;
            };
            if (hit != null) techs.put(r.tech, Text.truncate(hit, 120));
        }
    }

    /** Nuclei tags for the given technologies. */
    public static Set<String> tags(Set<String> techs) {
        Set<String> out = new LinkedHashSet<>();
        for (Rule r : RULES) if (techs.contains(r.tech)) for (String t : r.tags.split(",")) out.add(t.toLowerCase(Locale.ROOT));
        return out;
    }

    static RawResponse parseResponse(String raw) {
        RawResponse r = new RawResponse();
        if (raw == null) return r;
        String norm = raw.replace("\r\n", "\n");
        int split = norm.indexOf("\n\n");
        String head = split >= 0 ? norm.substring(0, split) : norm;
        r.body = split >= 0 ? norm.substring(split + 2) : "";
        String[] lines = head.split("\n");
        if (lines.length > 0) {
            String[] parts = lines[0].split(" ");
            if (parts.length > 1) {
                try {
                    r.status = Integer.parseInt(parts[1].trim());
                } catch (NumberFormatException ignored) {
                    // leave 0
                }
            }
        }
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c > 0) r.headers.add(new com.omniburp.model.Header(lines[i].substring(0, c).trim(), lines[i].substring(c + 1).trim()));
        }
        return r;
    }
}
