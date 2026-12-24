package com.omniburp.code;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.collect.PathTemplater;
import com.omniburp.model.Endpoint;
import com.omniburp.project.Folder;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * The code that belongs to the targets: scripts and pages seen in traffic, originals recovered from source maps, and an optional
 * local source folder chosen by the operator. Bodies are kept here in full because the endpoint repository shortens them. What came
 * from traffic is saved with the project; the local folder is only read.
 */
public final class CodeBase {
    private static final int MAX_TEXT = 6 * 1024 * 1024;
    private static final long MAX_TRAFFIC = 96L * 1024 * 1024;
    private static final long MAX_FOLDER = 64L * 1024 * 1024;
    private static final int MAX_FOLDER_FILES = 8000;
    private static final int MAX_FOLDER_FILE = 1024 * 1024;
    private static final int MAX_MAP_SOURCES = 3000;
    private static final int MAX_PAGES = 40;
    private static final Pattern SKIP_DIR = Pattern.compile("(?i)\\.git|\\.svn|\\.hg|\\.idea|\\.vscode|\\.gradle|\\.next|\\.nuxt|node_modules|bower_components|vendor|venv|\\.venv|__pycache__|site-packages|build|dist|out|target|bin|obj|coverage|packages");
    private static final Pattern SECRET_FILE = Pattern.compile("(?i)\\.env.*|.*\\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn|ppk|crt|cer)|id_(rsa|dsa|ecdsa|ed25519).*|credentials.*|secrets?\\..*|\\.npmrc|\\.netrc|\\.pypirc|\\.git-credentials|\\.htpasswd");
    private static final Pattern INLINE = Pattern.compile("(?is)<script\\b([^>]*)>(.*?)</script\\s*>");

    private static final String SUB = "code";

    /** One saved file. */
    private static final class Saved {
        public String name;
        public CodeFile.Source source;
        public String origin;
        public String lang;
        public Boolean inScope;
        public long ts;
        /** Results of static analysis engines, which take long to repeat. */
        public Map<String, List<CodeHit>> sast;
        /** See {@link CodeFile#also}. */
        public Set<String> also;
        public String text;
    }

    private final ApiRepository repo;
    private final java.util.function.Consumer<String> log;
    /** Changed on the worker thread only, so that code captured before a switch of projects stays with the earlier one. */
    private volatile Folder saved = Folder.none();
    private final Map<String, CodeFile> files = new LinkedHashMap<>();
    private long trafficBytes;
    private final AtomicLong version = new AtomicLong();
    private volatile Path folder;
    private volatile int skippedSecret;
    private volatile int skippedOther;
    private volatile boolean loading;
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(5000), r -> {
        Thread t = new Thread(r, "omniburp-code");
        t.setDaemon(true);
        t.setPriority(Thread.MIN_PRIORITY);
        return t;
    }, new ThreadPoolExecutor.DiscardPolicy());

    public CodeBase(ApiRepository repo, java.util.function.Consumer<String> log) {
        this.repo = repo;
        this.log = log;
    }

    /** Shows the code of another project. It is read and analysed in the background, see {@link #busy()}. */
    public void open(Folder f) {
        folder = null;
        if (worker.getQueue().remainingCapacity() == 0) worker.getQueue().poll();
        var switched = new java.util.concurrent.CountDownLatch(1);
        worker.execute(() -> {
            synchronized (files) {
                files.clear();
                trafficBytes = 0;
            }
            skippedSecret = skippedOther = 0;
            saved = f;
            version.incrementAndGet();
            switched.countDown();
            load(f);
        });
        try {
            if (!switched.await(10, TimeUnit.SECONDS)) log.accept("The code of the project is shown as soon as earlier code has been read");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void load(Folder f) {
        try {
            for (String n : f.list(SUB, ".json")) {
                if (saved != f || Thread.currentThread().isInterrupted()) return;
                try {
                    Saved s = Json.convert(f.read(SUB + "/" + n), Saved.class);
                    if (s == null || s.text == null || s.source == null || s.name == null) throw new IOException("incomplete");
                    CodeFile c = add(s.name, s.source, s.origin, s.lang, s.text, s.inScope, s.ts);
                    if (c != null && s.sast != null) c.sast.putAll(s.sast);
                    if (c != null && s.also != null) c.also.addAll(s.also);
                } catch (IOException | RuntimeException e) {
                    log.accept("Saved code " + n + " could not be read: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            log.accept("Saved code could not be read: " + e.getMessage());
        }
        version.incrementAndGet();
    }

    private void save(CodeFile f) {
        if (f.source == CodeFile.Source.FOLDER) return;
        Saved s = new Saved();
        s.name = f.name;
        s.source = f.source;
        s.origin = f.origin;
        s.lang = f.lang;
        s.inScope = f.inScope;
        s.ts = f.ts;
        s.sast = f.sast.isEmpty() ? null : f.sast;
        s.also = f.also.isEmpty() ? null : f.also;
        s.text = f.text;
        try {
            saved.write(SUB + "/" + f.id + ".json", s);
        } catch (IOException e) {
            log.accept("Code could not be saved: " + e.getMessage());
        }
    }

    private void forget(CodeFile f) {
        try {
            saved.delete(SUB + "/" + f.id + ".json");
        } catch (IOException e) {
            log.accept("Saved code could not be deleted: " + e.getMessage());
        }
    }

    /** Files that were just captured are still saved. */
    public void shutdown() {
        worker.shutdown();
        com.omniburp.project.ResultStore.await(worker);
        worker.shutdownNow();
    }

    public long version() {
        return version.get();
    }

    public boolean busy() {
        return loading || worker.getActiveCount() > 0 || !worker.getQueue().isEmpty();
    }

    // ------------------------------------------------------------------ collecting

    /** Called for every collected exchange; returns quickly and works in the background. */
    public void observe(ObservedExchange ex) {
        String body = ex.responseBody;
        if (body == null || body.length() < 20 || body.length() > MAX_TEXT || ex.status < 200 || ex.status >= 300) return;
        String ct = Text.nz(ex.responseHeader("Content-Type")).toLowerCase(Locale.ROOT), path = ex.path().toLowerCase(Locale.ROOT);
        boolean html = ct.contains("html"), js = ct.contains("javascript") || ct.contains("ecmascript") || path.endsWith(".js") || path.endsWith(".mjs");
        boolean map = path.endsWith(".map") && body.contains("\"sourcesContent\"");
        // JSONP and similar data served as script is not code
        if (!html && !map && !(js && ex.query() == null || js && path.matches(".*\\.m?js"))) return;
        String origin = ex.origin(), url = origin + ex.target;
        Boolean in = ex.inScope;
        worker.execute(() -> {
            if (map) sourceMap(url, origin, body, in);
            else if (html && !js) page(url, origin, body, in);
            else script(url, origin, body, in);
        });
    }

    private void script(String url, String origin, String text, Boolean in) {
        String name = url.replaceFirst("#.*", "");
        CodeFile f = add(name, CodeFile.Source.TRAFFIC, origin, "js", text, in);
        if (f == null) return;
        // a map that travels inside the script
        for (CodeHit h : f.hits) {
            if (!h.type().equals("sourcemap") || !h.value().startsWith("data:")) continue;
            int at = text.lastIndexOf("sourceMappingURL=data:"), comma = at < 0 ? -1 : text.indexOf(',', at);
            if (comma < 0) continue;
            try {
                String b64 = text.substring(comma + 1).trim().split("[\\s*]")[0];
                sourceMap(name + ".map", origin, new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8), in);
            } catch (IllegalArgumentException ignored) {
                // not Base64
            }
        }
    }

    /** Markup of a page plus its inline scripts. Pages of one template differ only in data, so known scripts are not repeated. */
    private void page(String url, String origin, String html, Boolean in) {
        Matcher m = INLINE.matcher(html);
        StringBuilder markup = new StringBuilder();
        int last = 0, n = 0;
        while (m.find()) {
            n++;
            markup.append(html, last, m.start()).append("<script").append(m.group(1)).append("></script>").append("\n".repeat((int) m.group(2).chars().filter(c -> c == '\n').count()));
            last = m.end();
            String code = m.group(2).trim();
            if (code.length() < 40 || m.group(1).toLowerCase(Locale.ROOT).matches("(?s).*type\\s*=\\s*[\"']?(application/(ld\\+)?json|text/(template|x-)).*")) continue;
            add(url.replaceFirst("[?#].*", "") + " (inline script " + n + ")", CodeFile.Source.TRAFFIC, origin, "js", code, in);
        }
        String rest = markup.append(html.substring(last)).toString();
        // one entry per page template
        String path = PathTemplater.template(url.substring(origin.length()).replaceFirst("[?#].*", "")).template();
        add(origin + path, CodeFile.Source.TRAFFIC, origin, "html", rest, in);
    }

    private void sourceMap(String url, String origin, String json, Boolean in) {
        JsonNode n = Json.tryTree(json.replaceFirst("^\\)\\]\\}'[^\\n]*\\n", ""));
        if (n == null) return;
        List<JsonNode> maps = new ArrayList<>(List.of(n));
        n.path("sections").forEach(s -> maps.add(s.path("map")));
        int count = 0;
        for (JsonNode map : maps) {
            JsonNode names = map.path("sources"), contents = map.path("sourcesContent");
            for (int i = 0; i < contents.size() && count < MAX_MAP_SOURCES; i++) {
                String name = names.path(i).asText("source-" + i), text = contents.path(i).asText("");
                if (text.length() < 20 || text.length() > MAX_TEXT || name.contains("node_modules") || name.contains("webpack/")) continue;
                String lang = CodeAnalyzer.language(name.replaceFirst("[?].*", ""));
                if (lang == null) continue;
                count++;
                add(url + " → " + name.replaceFirst("^webpack://[^/]*/", "").replaceFirst("^(\\.?\\.?/)+", ""), CodeFile.Source.MAP, origin, lang, text, in);
            }
        }
    }

    /** Stores and analyses one file; returns null when nothing changed. */
    private CodeFile add(String name, CodeFile.Source source, String origin, String lang, String text, Boolean in) {
        return add(name, source, origin, lang, text, in, 0);
    }

    /** {@code ts}: when a saved file was captured; 0 for a new one. */
    private CodeFile add(String name, CodeFile.Source source, String origin, String lang, String text, Boolean in, long ts) {
        String id = Text.shortId(source + "\n" + name);
        synchronized (files) {
            CodeFile old = files.get(id);
            if (old != null && old.text.equals(text)) {
                if (!java.util.Objects.equals(old.inScope, in)) {
                    old.inScope = in;
                    save(old);
                }
                return null;
            }
            // the same inline script on another page
            if (old == null && name.contains(" (inline script ")) {
                for (CodeFile x : files.values()) {
                    if (x.size != text.length() || !java.util.Objects.equals(x.origin, origin) || !x.text.equals(text)) continue;
                    // remembered per page template, for audits of a single page
                    if (x.also.size() < MAX_PAGES && java.util.stream.Stream.concat(x.also.stream(), java.util.stream.Stream.of(x.name)).noneMatch(n -> same(CodeScope.address(n).substring(origin.length()), CodeScope.address(name).substring(origin.length()))) && x.also.add(name)) save(x);
                    return null;
                }
            }
        }
        CodeFile f = new CodeFile(id, name, source, origin, lang, text);
        f.inScope = in;
        f.library = CodeAnalyzer.library(name);
        f.hits = CodeAnalyzer.analyse(f);
        if (ts > 0) f.ts = ts;
        List<CodeFile> dropped = new ArrayList<>();
        synchronized (files) {
            CodeFile old = files.remove(id);
            if (old != null && old.source != CodeFile.Source.FOLDER) trafficBytes -= old.size;
            files.put(id, f);
            if (source != CodeFile.Source.FOLDER) {
                trafficBytes += f.size;
                var it = files.values().iterator();
                while (trafficBytes > MAX_TRAFFIC && it.hasNext()) {
                    CodeFile x = it.next();
                    if (x.source == CodeFile.Source.FOLDER || x == f) continue;
                    trafficBytes -= x.size;
                    it.remove();
                    dropped.add(x);
                }
            }
        }
        if (ts == 0) save(f);
        dropped.forEach(this::forget);
        version.incrementAndGet();
        return f;
    }

    /** Replaces the results of one engine. */
    void sast(String engine, List<CodeFile> analysed, Map<CodeFile, List<CodeHit>> hits) {
        for (CodeFile f : analysed) {
            List<CodeHit> l = hits.get(f);
            boolean changed = l != null || f.sast.containsKey(engine);
            if (l == null) f.sast.remove(engine);
            else f.sast.put(engine, List.copyOf(l));
            if (changed) save(f);
        }
        version.incrementAndGet();
    }

    /** Deletes code from traffic; the local folder stays. */
    public void clear() {
        synchronized (files) {
            files.values().removeIf(f -> f.source != CodeFile.Source.FOLDER);
            trafficBytes = 0;
        }
        try {
            saved.clear(SUB);
        } catch (IOException e) {
            log.accept("Saved code could not be deleted: " + e.getMessage());
        }
        version.incrementAndGet();
    }

    // ------------------------------------------------------------------ local folder

    /** Reads a source folder (null or blank removes it). Read-only; credentials files, binaries and dependencies are skipped. */
    public void loadFolder(String path) {
        if (Text.blank(path)) {
            folder = null;
            dropFolder();
            return;
        }
        Path p;
        try {
            p = Path.of(path.trim().replaceAll("^\"|\"$", ""));
            if (!p.isAbsolute() || !Files.isDirectory(p)) throw new IllegalArgumentException("Not a folder: " + path + " (give its full path)");
            p = p.toRealPath();
        } catch (IOException | java.nio.file.InvalidPathException e) {
            throw new IllegalArgumentException("Not a folder: " + path);
        }
        if (p.getParent() == null || p.equals(Path.of(System.getProperty("user.home")).toAbsolutePath())) {
            throw new IllegalArgumentException("Choose the application's source folder, not a whole drive or home folder");
        }
        Path root = p;
        folder = root;
        loading = true;
        dropFolder();
        worker.execute(() -> {
            try {
                walk(root);
            } finally {
                loading = false;
                version.incrementAndGet();
            }
        });
    }

    private void dropFolder() {
        synchronized (files) {
            files.values().removeIf(f -> f.source == CodeFile.Source.FOLDER);
        }
        skippedSecret = skippedOther = 0;
        version.incrementAndGet();
    }

    private void walk(Path root) {
        long[] total = new long[2];
        try {
            Files.walkFileTree(root, Set.of(), 30, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes a) {
                    return !root.equals(folder) ? FileVisitResult.TERMINATE
                            : !d.equals(root) && SKIP_DIR.matcher(d.getFileName().toString()).matches() ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path f, BasicFileAttributes a) {
                    String n = f.getFileName().toString();
                    if (!a.isRegularFile()) return FileVisitResult.CONTINUE;   // links could lead out of the folder
                    if (SECRET_FILE.matcher(n).matches()) {
                        skippedSecret++;
                        return FileVisitResult.CONTINUE;
                    }
                    String lang = CodeAnalyzer.language(n);
                    if (lang == null || n.endsWith(".min.js") || n.matches("(?i)(package-lock|composer\\.lock|yarn).*")) return FileVisitResult.CONTINUE;
                    if (a.size() > MAX_FOLDER_FILE) {
                        skippedOther++;
                        return FileVisitResult.CONTINUE;
                    }
                    if (total[0] >= MAX_FOLDER_FILES || total[1] + a.size() > MAX_FOLDER) {
                        skippedOther++;
                        return FileVisitResult.TERMINATE;
                    }
                    try {
                        String text = new String(Files.readAllBytes(f), StandardCharsets.UTF_8);
                        if (text.indexOf('\0') >= 0 || text.isBlank()) return FileVisitResult.CONTINUE;
                        total[0]++;
                        total[1] += a.size();
                        add(root.relativize(f).toString().replace('\\', '/'), CodeFile.Source.FOLDER, null, lang, text, null);
                    } catch (IOException e) {
                        skippedOther++;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path f, IOException e) {
                    skippedOther++;
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException e) {
            skippedOther++;
        }
    }

    public Path folder() {
        return folder;
    }

    // ------------------------------------------------------------------ reading

    /** Files visible to a reader, e.g. only those of one run's targets. */
    public List<CodeFile> files(Predicate<CodeFile> visible) {
        synchronized (files) {
            return files.values().stream().filter(visible).toList();
        }
    }

    public CodeFile file(String id) {
        synchronized (files) {
            return files.get(id);
        }
    }

    public List<CodeHit> hits(Predicate<CodeFile> visible, String type, String query) {
        String q = Text.nz(query).toLowerCase(Locale.ROOT);
        List<CodeHit> out = new ArrayList<>();
        for (CodeFile f : files(visible)) {
            for (CodeHit h : f.allHits()) {
                if (!Text.blank(type) && !Set.of(type.split(",")).contains(h.type())) continue;
                if (!q.isEmpty() && !(h.title() + "\n" + h.value() + "\n" + h.snippet() + "\n" + h.file()).toLowerCase(Locale.ROOT).contains(q)) continue;
                out.add(h);
            }
        }
        out.sort(Comparator.comparingInt((CodeHit h) -> com.omniburp.scan.Finding.rank(h.severity())));
        return out;
    }

    /** A route found in code, merged over all places that mention it. */
    public static final class Route {
        public String method;
        public String path;
        /** Origin it was found on; null for routes of the local folder. */
        public String origin;
        /** Whether traffic to it has been captured. */
        public boolean seen;
        /** Captured endpoint with the same path, if any. */
        public String endpointId;
        public String title;
        public Set<String> params = new TreeSet<>();
        public List<CodeHit> at = new ArrayList<>();
    }

    public List<Route> routes(Predicate<CodeFile> visible) {
        List<Endpoint> known = repo.endpoints();
        Map<String, Route> out = new LinkedHashMap<>();
        for (CodeHit h : hits(visible, "route", null)) {
            CodeFile f = file(h.fileId());
            String origin = f == null ? null : f.origin;
            Route r = out.computeIfAbsent(origin + "\n" + h.method() + "\n" + shape(h.value()), k -> {
                Route x = new Route();
                x.method = h.method();
                x.path = h.value();
                x.origin = origin;
                x.title = h.title();
                for (Endpoint e : known) {
                    if (origin != null && !origin.equals(e.origin) || !same(h.value(), e.path)) continue;
                    if (h.method() != null && !h.method().equals(e.method)) continue;
                    x.seen = true;
                    x.endpointId = e.id;
                    break;
                }
                return x;
            });
            r.params.addAll(h.params());
            if (r.at.size() < 5) r.at.add(h);
        }
        // a call whose method is unknown adds nothing next to the same path with a method
        out.values().removeIf(r -> r.method == null && out.values().stream().anyMatch(x -> x.method != null && java.util.Objects.equals(x.origin, r.origin) && shape(x.path).equals(shape(r.path))));
        List<Route> l = new ArrayList<>(out.values());
        l.sort(Comparator.comparing((Route r) -> r.seen).thenComparing(r -> !r.path.matches("(?i).*(admin|internal|debug|private|export|import|upload|user|account|order|pay|token|password|config|graphql|api).*")).thenComparing(r -> r.path));
        return l;
    }

    private static String shape(String path) {
        return path.replaceAll("\\{[^}]*\\}", "{}").replaceAll("/+$", "").toLowerCase(Locale.ROOT);
    }

    /** Whether a route written in code is the one an endpoint path stands for. */
    public static boolean matches(String route, String path) {
        return same(route.replaceFirst("[?#].*", ""), path);
    }

    static boolean same(String a, String b) {
        String[] x = shape(a).split("/"), y = shape(PathTemplater.template(b).template()).split("/");
        if (x.length != y.length) return false;
        for (int i = 0; i < x.length; i++) if (!x[i].equals(y[i]) && !x[i].contains("{") && !y[i].contains("{")) return false;
        return true;
    }

    /** Parameter names the code uses anywhere, most frequent first; candidates for hidden parameters. */
    public List<String> parameterNames(String origin, int max) {
        Map<String, Integer> n = new LinkedHashMap<>();
        for (CodeHit h : hits(f -> f.origin == null || f.origin.equals(origin), "route", null)) h.params().forEach(p -> n.merge(p, 1, Integer::sum));
        return n.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).map(Map.Entry::getKey).filter(p -> p.matches("[\\w.-]{2,40}")).limit(max).toList();
    }

    /** Scripts and source maps the code refers to on its own site that have not been captured. */
    public List<String> missing(Predicate<CodeFile> visible) {
        Set<String> out = new LinkedHashSet<>();
        Set<String> have = new LinkedHashSet<>();
        for (CodeFile f : files(x -> x.origin != null)) have.add(f.name.replaceFirst("( →| \\(inline).*", "").replaceFirst("[?#].*", ""));
        for (CodeHit h : hits(visible, "script,sourcemap", null)) {
            CodeFile f = file(h.fileId());
            if (f == null || f.origin == null || f.source == CodeFile.Source.MAP || h.value().startsWith("data:") || h.value().contains("{")) continue;
            try {
                String base = f.name.replaceFirst(" \\(inline.*", "").replaceAll("[{}]", "").replace(" ", "%20");
                java.net.URI u = java.net.URI.create(base).resolve(h.value().startsWith("//") ? java.net.URI.create(f.origin).getScheme() + ":" + h.value() : h.value());
                String url = u.toString().replaceFirst("#.*", "");
                if (url.startsWith(f.origin + "/") && !have.contains(url.replaceFirst("[?].*", ""))) out.add(url);
            } catch (IllegalArgumentException ignored) {
                // not a URL after all
            }
        }
        return new ArrayList<>(out);
    }

    /** Text or regular-expression search with a little context. */
    public ArrayNode search(Predicate<CodeFile> visible, String query, boolean regex, int max) {
        if (Text.blank(query) || query.length() > 500) throw new IllegalArgumentException("Give a search text of at most 500 characters");
        Pattern p;
        try {
            p = Pattern.compile(regex ? query : Pattern.quote(query), Pattern.CASE_INSENSITIVE);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("Invalid regular expression: " + e.getDescription());
        }
        ArrayNode out = Json.arr();
        long end = System.nanoTime() + 5_000_000_000L;
        for (CodeFile f : files(visible)) {
            Matcher m = p.matcher(new Limited(f.text, end));
            int n = 0;
            try {
                while (out.size() < max && n < 20 && m.find()) {
                    if (m.end() == m.start()) continue;
                    n++;
                    out.addObject().put("file_id", f.id).put("file", f.name).put("line", f.line(m.start())).put("column", f.column(m.start()))
                            .put("text", Secrets.mask(Text.truncate(f.around(m.start(), Math.min(m.end(), m.start() + 200), 80, 160), 460)));
                }
            } catch (IllegalStateException e) {
                throw new IllegalArgumentException("The search took too long; use a simpler expression");
            }
            if (out.size() >= max) break;
        }
        return out;
    }

    /** Gives up on expressions that backtrack forever. */
    private record Limited(CharSequence s, long deadline) implements CharSequence {
        @Override
        public int length() {
            return s.length();
        }

        @Override
        public char charAt(int i) {
            if ((i & 0x3ff) == 0 && System.nanoTime() > deadline) throw new IllegalStateException("timeout");
            return s.charAt(i);
        }

        @Override
        public CharSequence subSequence(int a, int b) {
            return s.subSequence(a, b);
        }

        @Override
        public String toString() {
            return s.toString();
        }
    }

    /** Everything the dashboard needs, credentials shortened. */
    public ObjectNode overview() {
        ObjectNode o = Json.obj().put("version", version()).put("busy", busy());
        ArrayNode fs = o.putArray("files");
        Map<String, Integer> totals = new LinkedHashMap<>();
        for (CodeFile f : files(x -> true)) {
            ObjectNode n = (ObjectNode) Json.valueToTree(f);
            Map<String, Integer> c = f.counts();
            c.forEach((k, v) -> totals.merge(k, v, Integer::sum));
            n.set("hits", Json.valueToTree(c));
            fs.add(n);
        }
        o.set("totals", Json.valueToTree(totals));
        o.set("routes", Json.valueToTree(routes(x -> true)));
        ArrayNode hs = o.putArray("hits");
        for (CodeHit h : hits(x -> true, "sast,secret,sink,message,danger,access,comment,host", null)) {
            if (hs.size() >= 1500) break;
            hs.add(masked(h));
        }
        o.put("missing", missing(f -> !Boolean.FALSE.equals(f.inScope)).size());
        if (folder != null) o.putObject("folder").put("path", folder.toString()).put("skippedSecret", skippedSecret).put("skippedOther", skippedOther);
        return o;
    }

    public static JsonNode masked(CodeHit h) {
        ObjectNode n = (ObjectNode) Json.valueToTree(h);
        n.put("value", h.type().equals("secret") ? Secrets.shorten(h.value()) : Secrets.mask(h.value()));
        return n;
    }
}
