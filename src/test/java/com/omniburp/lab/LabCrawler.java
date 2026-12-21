package com.omniburp.lab;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.model.Header;
import com.omniburp.net.HttpSender;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.RawResponse;
import com.omniburp.util.Json;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Plays the role of a user browsing the lab through Burp: every request / response is recorded into the repository exactly as
 * the proxy listener would, so the collector, flags, token tracking and all scanner checks work on realistic captures.
 */
public final class LabCrawler {
    private final ApiRepository repo;
    private final HttpSender sender = new JdkHttpSender();

    public LabCrawler(ApiRepository repo) {
        this.repo = repo;
    }

    /** One browser identity: a cookie jar plus an optional bearer token. */
    public final class Browser {
        final Map<String, String> cookies = new LinkedHashMap<>();
        String bearer;
        String referer;

        public RawResponse get(String url) throws Exception {
            return send("GET", url, null, null);
        }

        public RawResponse page(String url) throws Exception {
            return send("GET", url, null, Map.of("Sec-Fetch-Dest", "document", "Accept", "text/html"));
        }

        public RawResponse postJson(String url, String json) throws Exception {
            return send("POST", url, json, null);
        }

        public RawResponse send(String method, String url, String json, Map<String, String> extra) throws Exception {
            ObservedExchange ex = ObservedExchange.of(method, url, 0, null);
            ex.header("User-Agent", "Mozilla/5.0 (OmniBurp lab crawler)");
            if (extra == null || !extra.containsKey("Accept")) ex.header("Accept", "application/json, text/plain, */*");
            if (extra != null) extra.forEach(ex::header);
            if (bearer != null) ex.header("Authorization", "Bearer " + bearer);
            if (!cookies.isEmpty()) {
                StringBuilder c = new StringBuilder();
                cookies.forEach((k, v) -> c.append(c.length() == 0 ? "" : "; ").append(k).append('=').append(v));
                ex.header("Cookie", c.toString());
            }
            if (referer != null) ex.header("Referer", referer);
            if (json != null) ex.body("application/json", json);
            URI u = URI.create(url);
            RawResponse r = sender.send(new HttpSender.Target(u.getHost(), u.getPort(), "https".equals(u.getScheme())), ex.rawRequest());
            ex.status = r.status;
            ex.responseBody = r.body;
            ex.responseHeaders = new ArrayList<>(r.headers);
            for (Header h : r.headers) {
                if (h.name.equalsIgnoreCase("Set-Cookie")) {
                    String kv = h.value.split(";", 2)[0];
                    int i = kv.indexOf('=');
                    if (i > 0) cookies.put(kv.substring(0, i).trim(), kv.substring(i + 1).trim());
                }
            }
            repo.record(ex);
            return r;
        }

        public String login(String base, String user, String password) throws Exception {
            RawResponse r = postJson(base + "/api/auth/login", "{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}");
            JsonNode n = Json.tree(r.body);
            bearer = n.path("token").asText(null);
            if (bearer == null) throw new IllegalStateException("login failed for " + user + ": " + r.status + " " + r.body);
            return bearer;
        }
    }

    public Browser browser() {
        return new Browser();
    }

    /** alice, bob and an anonymous visitor using the Java lab. */
    public void crawlJava(String base) throws Exception {
        for (String[] cred : new String[][]{{"alice", "alice123", "101"}, {"bob", "bob123", "201"}}) {
            Browser b = browser();
            b.page(base + "/");
            b.referer = base + "/";
            b.login(base, cred[0], cred[1]);
            b.get(base + "/api/me");
            b.get(base + "/api/orders");
            b.get(base + "/api/users/" + (cred[0].equals("alice") ? 1 : 2));
            b.get(base + "/api/items/" + cred[2]);
            b.get(base + "/api/items?q=widget");
            b.get(base + "/api/products?category=gadgets");
            b.get(base + "/api/products/" + (cred[0].equals("alice") ? 1 : 3));
            b.get(base + "/api/preferences");
            b.postJson(base + "/api/import", "{\"name\":\"" + cred[0] + "-widget\",\"quantity\":2,\"meta\":{\"source\":\"csv\"}}");
        }
        Browser anon = browser();
        anon.get(base + "/api/products?category=books");
    }

    /** A visitor using the Python (Jinja2 / pickle) lab. */
    public void crawlPython(String base) throws Exception {
        Browser b = browser();
        b.get(base + "/api/prefs");          // sets the pickle cookie
        b.get(base + "/api/prefs");
        b.get(base + "/api/hello?name=guest");
        b.postJson(base + "/api/greet", "{\"name\":\"guest\"}");
        b.get(base + "/api/safe?name=guest");
    }

    /** A visitor using the Node.js (prototype pollution) lab. */
    public void crawlNode(String base) throws Exception {
        Browser b = browser();
        b.get(base + "/api/status");
        b.postJson(base + "/api/profile", "{\"name\":\"carol\",\"bio\":{\"text\":\"hi\"}}");
        b.postJson(base + "/api/settings", "{\"theme\":\"dark\",\"layout\":{\"compact\":true}}");
        b.get(base + "/api/search?term=lamp&page=1");
    }

    public static List<String> labSummary(VulnLab java, ExternalLab py, ExternalLab node) {
        List<String> out = new ArrayList<>();
        out.add("Java lab   " + java.base());
        out.add("Python lab " + (py == null ? "(not started: python + jinja2 required)" : py.base()));
        out.add("Node lab   " + (node == null ? "(not started: node required)" : node.base()));
        return out;
    }
}
