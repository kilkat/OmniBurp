package com.omniburp.lab;

import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.net.HttpSender;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.OobService;
import com.omniburp.net.RawResponse;
import com.omniburp.util.Json;
import com.omniburp.util.Text;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A shop whose interesting parts only show in its code or under unusual requests. Loopback only, test sources only.
 *
 * <pre>
 *  /static/app.min.js(.map)        bundle whose source map holds the originals: DOM XSS, a message handler, hidden admin routes
 *  /static/lazy.js                 referenced by the bundle, never loaded; names one more route
 *  /api/internal/users?name=       only named in code; the name reaches a query                (SQL injection)
 *  /api/me                         reflects any Origin, with credentials                       (CORS)
 *  /api/public                     reflects nothing                                            (safe reference)
 *  /api/orders                     ?debug=1 adds internals                                     (hidden parameter)
 *  /admin/stats                    403, but /admin/stats/ is served                            (access rule bypass)
 *  /admin/keys                     403 however it is written                                   (safe reference)
 *  POST /api/coupon                one use per user, checked and set in two steps              (race condition)
 *  POST /api/vote                  the same, atomically                                        (safe reference)
 *  /api/preview?url=               fetches the URL                                             (blind SSRF)
 * </pre>
 */
public final class BountyLab implements AutoCloseable {
    private final HttpServer http;
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "bounty-lab");
        t.setDaemon(true);
        return t;
    });
    private final AtomicInteger coupon = new AtomicInteger(), vote = new AtomicInteger();
    /** Every request line with its headers, for assertions about what tools send. */
    public final List<String> requests = new CopyOnWriteArrayList<>();
    public final Oob oob = new Oob();

    /** Callback hosts under .oob.test, "contacted" by the lab itself. */
    public static final class Oob implements OobService {
        private final AtomicInteger n = new AtomicInteger();
        private final List<Interaction> waiting = new ArrayList<>();

        @Override
        public String unavailable() {
            return null;
        }

        @Override
        public String newHost() {
            return "x" + n.incrementAndGet() + Text.randomToken(4) + ".oob.test";
        }

        @Override
        public synchronized List<Interaction> poll() {
            List<Interaction> l = List.copyOf(waiting);
            waiting.clear();
            return l;
        }

        synchronized void contact(String host, String type) {
            waiting.add(new Interaction(host, type, "127.0.0.1", System.currentTimeMillis(), type + " " + host));
        }
    }

    static final String VIEW = """
            import { api } from './api';

            /** Shows the greeting the link carries, e.g. /#name=Kim */
            export function greet() {
              const name = decodeURIComponent(location.hash.slice(6));
              document.getElementById('hello').innerHTML = 'Hello ' + name;
            }

            window.addEventListener('message', (e) => {
              if (e.data.type === 'theme') document.body.className = e.data.value;
              if (e.data.type === 'run') eval(e.data.code);
            });

            export async function orders(userId) {
              const r = await api(`/api/orders?user=${userId}`);
              return r.items.map((o) => o.title);
            }
            """;
    static final String ADMIN = """
            import { api } from './api';

            // TODO: remove before launch, no permission check on the server yet
            export async function findUsers(name) {
              return api('/api/internal/users?name=' + encodeURIComponent(name));
            }

            export function canSeeAdmin(user) {
              return user.role === 'admin' || localStorage.getItem('forceAdmin') === '1';
            }

            export const loadReports = () => import('/static/lazy.js');
            """;
    static final String API = """
            export async function api(path, options) {
              const r = await fetch(path, Object.assign({ credentials: 'include' }, options));
              if (!r.ok) throw new Error(path + ' ' + r.status);
              return r.json();
            }
            """;
    private static final String BUNDLE = "(()=>{async function a(b,c){const d=await fetch(b,Object.assign({credentials:\"include\"},c));return d.json()}function e(){document.getElementById(\"hello\").innerHTML=\"Hello \"+decodeURIComponent(location.hash.slice(6))}"
            + "window.addEventListener(\"message\",b=>{\"run\"===b.data.type&&eval(b.data.code)});const f=b=>a(\"/api/internal/users?name=\"+encodeURIComponent(b)),g=()=>import(\"/static/lazy.js\");e();window.shop={findUsers:f,loadReports:g}})();\n//# sourceMappingURL=app.min.js.map\n";
    private static final String LAZY = "export async function exportAll(format){const r=await fetch('/api/internal/export?format='+format,{method:'POST'});return r.text()}\n";

    public BountyLab() throws Exception {
        http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        http.setExecutor(pool);
        http.createContext("/", this::handle);
        http.start();
    }

    public String base() {
        return "http://127.0.0.1:" + http.getAddress().getPort();
    }

    @Override
    public void close() {
        http.stop(0);
        pool.shutdownNow();
    }

    private static String param(URI u, String name) {
        for (String p : Text.nz(u.getRawQuery()).split("&")) if (p.startsWith(name + "=")) return URLDecoder.decode(p.substring(name.length() + 1), StandardCharsets.UTF_8);
        return null;
    }

    private static void send(HttpExchange x, int status, String type, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type", type);
        x.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
        if (b.length > 0) x.getResponseBody().write(b);
        x.close();
    }

    private static String map() {
        var m = Json.obj().put("version", 3).put("file", "app.min.js").put("mappings", "");
        m.set("sources", Json.arr().add("webpack://shop/./src/view.js").add("webpack://shop/./src/admin.js").add("webpack://shop/./src/api.js").add("webpack://shop/./node_modules/react/index.js"));
        m.set("sourcesContent", Json.arr().add(VIEW).add(ADMIN).add(API).add("module.exports = require('./cjs/react.production.min.js');"));
        return Json.write(m);
    }

    private void handle(HttpExchange x) throws java.io.IOException {
        URI u = x.getRequestURI();
        StringBuilder sb = new StringBuilder(x.getRequestMethod()).append(' ').append(u);
        x.getRequestHeaders().forEach((k, v) -> sb.append('\n').append(k).append(": ").append(String.join(", ", v)));
        requests.add(sb.toString());
        x.getRequestBody().readAllBytes();
        boolean in = Text.nz(x.getRequestHeaders().getFirst("Cookie")).contains("session=alice");
        String json = "application/json", js = "application/javascript", path = u.getPath();
        if (path.startsWith("/api/") && !in) {
            send(x, 401, json, "{\"error\":\"login required\"}");
            return;
        }
        switch (path) {
            case "/" -> send(x, 200, "text/html; charset=utf-8", "<!doctype html><title>Shop</title><h1 id=\"hello\"></h1><script src=\"/static/vendor.js\"></script><script src=\"/static/app.min.js\"></script>");
            case "/static/app.min.js" -> send(x, 200, js, BUNDLE);
            case "/static/app.min.js.map" -> send(x, 200, json, map());
            case "/static/lazy.js" -> send(x, 200, js, LAZY);
            case "/static/vendor.js" -> send(x, 200, js, "/*! lib v1 | MIT License */function q(s){return document.querySelector(s)}q('body').innerHTML+='';");
            case "/api/me" -> {
                String o = x.getRequestHeaders().getFirst("Origin");
                if (o != null) {
                    x.getResponseHeaders().set("Access-Control-Allow-Origin", o);
                    x.getResponseHeaders().set("Access-Control-Allow-Credentials", "true");
                }
                send(x, 200, json, "{\"id\":7,\"name\":\"alice\",\"email\":\"alice@shop.test\"}");
            }
            case "/api/public" -> send(x, 200, json, "{\"version\":\"1.4\"}");
            case "/api/orders" -> send(x, 200, json, "{\"items\":[{\"id\":1,\"title\":\"lamp\"},{\"id\":2,\"title\":\"desk\"}]" + ("1".equals(param(u, "debug")) ? ",\"debug\":{\"sql\":\"select * from orders where owner=7\",\"db\":\"10.0.0.5\",\"user\":\"shop_rw\"}" : "") + "}");
            case "/api/internal/users" -> {
                String n = Text.nz(param(u, "name"));
                if (n.matches("(?i).*'\\s*or\\s*'?1'?\\s*=\\s*'?1.*")) send(x, 200, json, "[{\"name\":\"alice\"},{\"name\":\"bob\"},{\"name\":\"root\"}]");
                else if (n.chars().filter(c -> c == '\'').count() % 2 == 1) send(x, 500, json, "{\"error\":\"You have an error in your SQL syntax near '" + n.replace("\"", "") + "'\"}");
                else send(x, 200, json, n.equals("alice") ? "[{\"name\":\"alice\"}]" : "[]");
            }
            case "/api/internal/export" -> send(x, x.getRequestMethod().equals("POST") ? 200 : 405, "text/csv", "id,name\n7,alice\n");
            case "/admin/stats/" -> send(x, 200, json, "{\"revenue\":120331,\"orders\":812,\"customers\":[\"alice\",\"bob\"]}");
            case "/admin/stats", "/admin/keys" -> send(x, 403, "text/html", "<h1>403 Forbidden</h1>");
            case "/api/coupon" -> {
                boolean used = coupon.get() > 0;
                try {
                    Thread.sleep(60);   // the gap between looking and marking
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                if (!used) coupon.incrementAndGet();
                send(x, used ? 409 : 200, json, used ? "{\"error\":\"already used\"}" : "{\"ok\":true,\"credit\":10}");
            }
            case "/api/vote" -> {
                boolean first = vote.compareAndSet(0, 1);
                send(x, first ? 200 : 409, json, first ? "{\"ok\":true}" : "{\"error\":\"already voted\"}");
            }
            case "/api/preview" -> {
                Matcher m = Pattern.compile("^https?://([\\w.-]+\\.oob\\.test)").matcher(Text.nz(param(u, "url")));
                if (m.find()) {
                    oob.contact(m.group(1), "DNS");
                    oob.contact(m.group(1), "HTTP");
                }
                send(x, 202, json, "{\"status\":\"queued\"}");
            }
            default -> send(x, 404, json, "{\"error\":\"not found\"}");
        }
    }

    /** Resets the state that the race checks use up. */
    public void reset() {
        coupon.set(0);
        vote.set(0);
    }

    // ------------------------------------------------------------------ browsing

    /** What a signed-in user's browser would send, recorded as the proxy would. */
    public void browse(ApiRepository repo) throws Exception {
        visit(repo, "GET", "/", null, false);
        code(repo);
        for (String p : List.of("/api/me", "/api/public", "/api/orders?user=7", "/admin/stats", "/admin/keys", "/api/preview?url=https%3A%2F%2Fexample.com%2Fa.png")) visit(repo, "GET", p, null, true);
        visit(repo, "POST", "/api/coupon", "{\"code\":\"WELCOME\"}", true);
        visit(repo, "POST", "/api/vote", "{\"poll\":3}", true);
        reset();
        requests.clear();
    }

    /** Loads the scripts only. */
    public void code(ApiRepository repo) throws Exception {
        for (String p : List.of("/static/vendor.js", "/static/app.min.js", "/static/app.min.js.map")) visit(repo, "GET", p, null, false);
    }

    private void visit(ApiRepository repo, String method, String path, String json, boolean xhr) throws Exception {
        ObservedExchange ex = ObservedExchange.of(method, base() + path, 0, null);
        ex.header("Cookie", "session=alice-3f9d2c71").header("User-Agent", "Mozilla/5.0");
        if (xhr) ex.header("Accept", "application/json").header("Sec-Fetch-Dest", "empty").header("Referer", base() + "/");
        if (json != null) ex.body("application/json", json);
        URI u = URI.create(base());
        RawResponse r = new JdkHttpSender().send(new HttpSender.Target(u.getHost(), u.getPort(), false), ex.rawRequest());
        ex.status = r.status;
        ex.responseBody = r.body;
        ex.responseHeaders = new ArrayList<>(r.headers);
        ex.inScope = true;
        repo.record(ex);
    }

    static Map<String, String> sources() {
        return Map.of("view.js", VIEW, "admin.js", ADMIN, "api.js", API);
    }
}
