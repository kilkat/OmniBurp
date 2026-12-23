package com.omniburp.project;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.AuditStore;
import com.omniburp.code.CodeFile;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.io.Closeable;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Assessment projects. Each one is a folder that holds everything OmniBurp collected and found for it: traffic, code, scans,
 * fuzzing jobs, AI runs, code audits and test sessions. One project is open at a time; what happens goes into that one and stays
 * until the operator deletes it.
 */
public final class Projects {
    /** Name of the project that exists before the operator makes one. */
    public static final String DEFAULT_NAME = "Default project";
    private static final String FILE = "project.json";
    private static final String ENDPOINTS = "traffic/endpoints";
    private static final String STATE = "traffic/state.json";
    private static final String REPORT = "report.json";
    private static final List<String> FOLDERS = List.of("traffic", "code", "audits", "scans", "fuzz", "ai");
    private static final int MAX_ITEMS = 300;
    private static final Pattern RESERVED = Pattern.compile("(?i)(con|prn|aux|nul|com\\d|lpt\\d)(\\..*)?");

    /** What project.json says. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static final class Project {
        public String id = "p-" + Text.randomToken(4);
        public String name;
        /** The operator's own remark, for example the period or the contact of an assessment. */
        public String note = "";
        public long created = System.currentTimeMillis();
        /** Last time it was opened, and last time something in it changed. */
        public long opened;
        public long changed;
        /** Numbers for the list, so that a closed project need not be read. */
        public ObjectNode stats;
        @JsonIgnore
        transient Folder folder = Folder.none();
    }

    private final OmniBurpCore core;
    private final Path root;
    private final HostProject host;
    private final Map<String, Project> projects = new ConcurrentHashMap<>();
    private volatile Project active;
    /** Why something could not be saved; null when all is well. */
    private volatile String error;
    /** Kept here only when nothing is saved. */
    private JsonNode report;
    /** State of the results and of the code when the description was written. */
    private String seen = "";
    private long seenCode;
    private ScheduledExecutorService timer;
    private Closeable lock;

    /** {@code dataDir} null keeps everything in memory, in a single project. */
    public Projects(OmniBurpCore core, Path dataDir, HostProject host) {
        this.core = core;
        this.host = host;
        Path dir = dataDir == null ? null : dataDir.resolve("projects");
        if (dir != null) {
            try {
                Files.createDirectories(dir);
                // captured traffic holds login cookies: nobody else on a shared computer may read it
                if (Files.getFileStore(dir).supportsFileAttributeView("posix")) Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
            } catch (IOException e) {
                error = "Results are not saved: " + dir + " cannot be used (" + e.getMessage() + ")";
                core.log(error);
                dir = null;
            }
        }
        this.root = dir;
        if (root == null) {
            active = new Project();
            active.name = DEFAULT_NAME;
            projects.put(active.id, active);
            return;
        }
        scan();
        first(dataDir.resolve("audits"));
    }

    // ------------------------------------------------------------------ one Burp window per project

    /** Held while a project is open; null when another Burp window has it. Stays outside the project's folder, which could not be renamed otherwise. */
    private Closeable lock(Project p) {
        FileChannel c = null;
        try {
            c = FileChannel.open(Files.createDirectories(root.resolve(".locks")).resolve(p.id), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            if (c.tryLock() != null) return c;
        } catch (OverlappingFileLockException e) {
            // open in this process
        } catch (IOException e) {
            core.log("Projects are not protected against a second Burp window: " + e.getMessage());   // a file system without locks
            return c == null ? () -> { } : c;
        }
        release(c);
        return null;
    }

    private static void release(Closeable lock) {
        try {
            if (lock != null) lock.close();
        } catch (IOException ignored) {
            // released with the process at the latest
        }
    }

    /** For tests: what the system does when the process dies. */
    void release() {
        release(lock);
        lock = null;
    }

    private Closeable need(Project p) {
        Closeable l = lock(p);
        if (l == null) throw new IllegalStateException("This project is open in another Burp window");
        return l;
    }

    // ------------------------------------------------------------------ choosing a project

    /** Reads the folders. Called again for the list, because another Burp window or the file manager may have changed them. */
    private void scan() {
        projects.values().removeIf(p -> p != active && !Files.isDirectory(p.folder.path()));
        try (var l = Files.list(root)) {
            for (Path d : l.filter(Files::isDirectory).sorted().toList()) {
                if (active != null && d.equals(active.folder.path())) continue;
                Project old = projects.values().stream().filter(x -> d.equals(x.folder.path())).findFirst().orElse(null);
                Folder f = old == null ? new Folder(d) : old.folder;
                if (FOLDERS.stream().noneMatch(s -> Files.isDirectory(d.resolve(s))) && !Files.exists(d.resolve(FILE))) continue;
                Project p = null;
                try {
                    p = Json.convert(f.read(FILE), Project.class);
                } catch (IOException | RuntimeException e) {
                    core.log(d.getFileName() + "/" + FILE + " could not be read: " + e.getMessage());
                }
                // a description that is missing or damaged, or a copy of another project's folder
                if (old != null) projects.remove(old.id);
                boolean unknown = p == null || p.id == null || !p.id.matches("p-[0-9a-f]{4,32}") || projects.containsKey(p.id);
                if (p == null) p = new Project();
                if (Text.blank(p.name) || unknown) p.name = d.getFileName().toString();
                if (unknown) p.id = "p-" + Text.sha1(d.getFileName().toString()).substring(0, 8);
                p.folder = f;
                projects.put(p.id, p);
            }
        } catch (IOException e) {
            core.log("The projects could not be read: " + e.getMessage());
        }
    }

    /** The project to start with. A Burp project file goes back to its own, a new file gets a new one. */
    private void first(Path oldAudits) {
        boolean none = projects.isEmpty();
        String linked = host == null ? null : host.get("project"), burp = host == null ? null : host.name();
        Project p = linked == null ? null : projects.get(linked);
        if (p == null) {
            if (linked != null) host.set("until", null);   // the project is gone or on another computer: read the history again
            if (!Text.blank(burp)) p = make(free(burp));
            else p = projects.values().stream().max(Comparator.comparingLong(x -> x.opened)).orElse(null);
            if (p == null) p = make(DEFAULT_NAME);
        }
        if (none) adopt(oldAudits, p);
        Closeable l = lock(p);
        if (l == null) {
            core.log("The project " + p.name + " is open in another Burp window; a new one is used here.");
            p = make(free(Text.blank(burp) ? DEFAULT_NAME : burp));
            l = lock(p);
        }
        load(p, l);
    }

    /** Earlier versions kept the audits of all sites in one folder. */
    private void adopt(Path old, Project p) {
        if (!Files.isDirectory(old)) return;
        try (var l = Files.list(old)) {
            for (Path f : l.filter(x -> x.toString().endsWith(".json")).toList()) p.folder.adopt(f, "audits/" + f.getFileName());
        } catch (IOException e) {
            core.log("Audits of an earlier version could not be taken over: " + e.getMessage());
        }
        try {
            Files.deleteIfExists(old);
        } catch (IOException ignored) {
            // something else is in it
        }
    }

    private String free(String name) {
        String n = name;
        for (int i = 2; taken(n, null); i++) n = name + " (" + i + ")";
        return n;
    }

    private boolean taken(String name, Project except) {
        return projects.values().stream().anyMatch(p -> p != except && p.name.equalsIgnoreCase(name));
    }

    private Project make(String name) {
        Project p = new Project();
        p.name = name;
        p.opened = p.changed = p.created;
        p.stats = Json.obj();
        p.folder = new Folder(root.resolve(folderName(name)));
        describe(p);
        projects.put(p.id, p);
        return p;
    }

    /** A folder name every system accepts, close to the project's name and not in use. */
    private String folderName(String name) {
        String n = Normalizer.normalize(name, Normalizer.Form.NFC).replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]+", "_").strip().replaceAll("^\\.+|[. ]+$", "");
        if (n.length() > 60) n = n.substring(0, Character.isHighSurrogate(n.charAt(59)) ? 59 : 60).strip();
        if (n.isEmpty()) n = "project";
        if (RESERVED.matcher(n).matches()) n = "_" + n;
        String f = n;
        for (int i = 2; Files.exists(root.resolve(f)); i++) f = n + " (" + i + ")";
        return f;
    }

    private void describe(Project p) {
        try {
            p.folder.write(FILE, p);
        } catch (IOException e) {
            failed(e);
        }
    }

    private void failed(IOException e) {
        String m = "Results could not be saved: " + e.getMessage();
        if (!m.equals(error)) core.log(m);
        error = m;
    }

    // ------------------------------------------------------------------ open project

    public Project active() {
        return active;
    }

    /** Things that are being worked on and would end up in the wrong project. */
    private int running() {
        return core.scans.store.running() + core.fuzz.store.running() + core.ai.store.running() + (core.sast.running() ? 1 : 0);
    }

    private void idle() {
        if (running() > 0) throw new IllegalStateException("Tests are still running. Wait for them or stop them first.");
    }

    private void load(Project p, Closeable held) {
        release(lock);
        lock = held;
        Folder f = p.folder;
        core.ai.open(f);
        core.scans.store.open(f);
        core.fuzz.store.open(f);
        core.audits.open(f);
        core.idor.open(f);
        core.sast.reset();
        List<Endpoint> eps = new ArrayList<>();
        ApiRepository.State state = null;
        try {
            f.list(ENDPOINTS, ".json").parallelStream().map(n -> {
                try {
                    return Json.convert(f.read(ENDPOINTS + "/" + n), Endpoint.class);
                } catch (IOException | RuntimeException e) {
                    core.log("Saved endpoint " + n + " could not be read: " + e.getMessage());
                    return null;
                }
            }).filter(Objects::nonNull).forEachOrdered(eps::add);
            eps.sort(Comparator.comparingLong(e -> e.firstSeen));   // as they were collected
            JsonNode s = f.read(STATE);
            if (s != null) state = Json.convert(s, ApiRepository.State.class);
        } catch (IOException | RuntimeException e) {
            core.log("Saved traffic could not be read: " + e.getMessage());
        }
        core.repo.load(eps, state);
        core.code.open(f);
        active = p;
        seen = key();
        seenCode = -1;
        p.opened = System.currentTimeMillis();
        describe(p);
        if (host != null) host.set("project", p.id);
    }

    private Project find(String id) {
        Project p = projects.get(id);
        if (p == null) throw new IllegalArgumentException("Unknown project");
        return p;
    }

    private void saving() {
        if (root == null) throw new IllegalStateException("Projects need a folder on this computer; nothing is saved at the moment");
    }

    private static String name(String s) {
        String n = Text.nz(s).replaceAll("[\\s\\p{Cntrl}]+", " ").strip();
        if (n.isEmpty() || n.length() > 80) throw new IllegalArgumentException("Give the project a name of up to 80 characters");
        return n;
    }

    public synchronized Project create(String name, String note) {
        saving();
        idle();
        String n = name(name);
        if (taken(n, null)) throw new IllegalArgumentException("A project with this name exists already");
        Project p = make(n);
        p.note = Text.truncate(Text.nz(note).strip(), 2000);
        return open(p.id);
    }

    /** Switches to another project: from now on it is the one shown and the one new results go to. */
    public synchronized Project open(String id) {
        Project p = find(id);
        if (p == active) return p;
        idle();
        Closeable l = need(p);
        flush();
        load(p, l);
        return p;
    }

    public synchronized Project edit(String id, String name, String note) {
        Project p = find(id);
        saving();
        Closeable l = p == active ? null : need(p);
        try {
            return edit(p, name, note);
        } finally {
            release(l);
        }
    }

    private Project edit(Project p, String name, String note) {
        if (note != null) p.note = Text.truncate(note.strip(), 2000);
        if (name != null && !name(name).equals(p.name)) {
            String n = name(name);
            if (taken(n, p)) throw new IllegalArgumentException("A project with this name exists already");
            try {
                p.folder.rename(root.resolve(folderName(n)));
            } catch (IOException e) {
                throw new IllegalStateException("The folder could not be renamed. Close files of the project that are open in other programs. (" + e.getMessage() + ")");
            }
            p.name = n;
        }
        describe(p);
        return p;
    }

    /** Deletes a project with everything in it. */
    public synchronized void delete(String id) {
        Project p = find(id);
        saving();
        if (p == active) {
            idle();
            Closeable l = null;
            Project next = null;
            for (Project x : projects.values().stream().filter(x -> x != p).sorted(Comparator.comparingLong((Project x) -> -x.opened)).toList()) {
                if ((l = lock(x)) == null) continue;
                next = x;
                break;
            }
            if (next == null) l = lock(next = make(free(DEFAULT_NAME)));
            load(next, l);
        } else {
            release(need(p));
        }
        Path dir = p.folder.path();
        p.folder.close();
        projects.remove(p.id);
        try {
            if (dir != null && root.equals(dir.getParent())) Folder.deleteTree(dir);
        } catch (IOException e) {
            throw new IllegalStateException("Some files of the project could not be deleted: " + dir + " (" + e.getMessage() + ")");
        }
        try {
            Files.deleteIfExists(root.resolve(".locks").resolve(p.id));
        } catch (IOException ignored) {
            // an empty file
        }
    }

    // ------------------------------------------------------------------ saving

    public synchronized void start() {
        if (root == null || timer != null) return;
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "omniburp-save");
            t.setDaemon(true);
            return t;
        });
        timer.scheduleWithFixedDelay(() -> {
            try {
                flush();
            } catch (RuntimeException e) {
                core.log("Saving failed: " + e);
            }
        }, 5, 5, TimeUnit.SECONDS);
    }

    /** Writes what changed since the last time. Finished results are written at once and not here. */
    public synchronized void flush() {
        Project p = active;
        if (!p.folder.saves()) return;
        ApiRepository.Changes c = core.repo.changes();
        try {
            for (Endpoint e : c.endpoints()) p.folder.write(ENDPOINTS + "/" + e.id + ".json", e);
            for (String id : c.gone()) p.folder.delete(ENDPOINTS + "/" + id + ".json");
            if (c.state() != null) {
                p.folder.write(STATE, c.state());
                if (host != null) host.set("until", String.valueOf(Math.max(until(host), c.state().latest)));   // may have been reached in another project
            }
            int unsaved = core.scans.store.flush() + core.fuzz.store.flush() + core.ai.store.flush();
            String now = key();
            long code = core.code.version();
            boolean changed = c.state() != null || !now.equals(seen);
            if (changed || code != seenCode) {
                p.stats = stats();
                if (changed) p.changed = System.currentTimeMillis();
                p.folder.write(FILE, p);
                seen = now;
                seenCode = code;
            }
            if (unsaved > 0) throw new IOException(unsaved + " result(s) are only in memory");
            error = null;
        } catch (IOException e) {
            core.repo.retry(c);
            failed(e);
        }
    }

    /** Time of the latest message of a Burp project file that is already in an OmniBurp project; 0 when there is none. */
    public static long until(HostProject host) {
        String v = host.get("until");
        return v != null && v.matches("\\d{1,18}") ? Long.parseLong(v) : 0;
    }

    /** What the operator entered for the report of the open project; null when nothing was. */
    public synchronized JsonNode report() {
        if (!active.folder.saves()) return report;
        try {
            return active.folder.read(REPORT);
        } catch (IOException e) {
            core.log(REPORT + " could not be read: " + e.getMessage());
            return null;
        }
    }

    public synchronized void report(String project, JsonNode form) {
        if (!active.id.equals(project)) throw new IllegalStateException("Another project is open");
        report = form;
        try {
            active.folder.write(REPORT, form);
        } catch (IOException e) {
            failed(e);
        }
    }

    public synchronized void close() {
        if (timer != null) timer.shutdownNow();
        timer = null;
        flush();
        release();
    }

    /** Changes whenever a result does. */
    private String key() {
        return core.audits.version() + "|" + core.scans.store.version() + "|" + core.fuzz.store.version() + "|" + core.ai.store.version();
    }

    private ObjectNode stats() {
        ObjectNode o = Json.obj();
        Map<String, Integer> sites = new LinkedHashMap<>();
        List<Endpoint> eps = core.repo.endpoints();
        for (Endpoint e : eps) sites.merge(e.origin.replaceFirst("^\\w+://", ""), 1, Integer::sum);
        ArrayNode l = o.putArray("sites");
        sites.entrySet().stream().sorted(Map.Entry.<String, Integer>comparingByValue().reversed()).limit(50).forEach(e -> l.addObject().put("name", e.getKey()).put("endpoints", e.getValue()));
        o.put("endpoints", eps.size()).put("code", core.code.files(f -> f.source != CodeFile.Source.FOLDER).size());
        o.put("scans", core.scans.store.size()).put("fuzz", core.fuzz.store.size()).put("ai", core.ai.store.size());
        o.put("issues", core.audits.issues().size()).put("sessions", core.idor.sessions().size() - 1);
        return o;
    }

    // ------------------------------------------------------------------ for the dashboard

    private ObjectNode summary(Project p) {
        ObjectNode o = Json.obj().put("id", p.id).put("name", p.name).put("note", p.note).put("created", p.created).put("opened", p.opened).put("changed", p.changed).put("active", p == active);
        if (p.folder.saves()) o.put("folder", p.folder.path().getFileName().toString()).put("path", p.folder.path().toString());
        o.set("stats", p.stats == null ? Json.obj() : p.stats);
        return o;
    }

    /** The open project, for every page. */
    public ObjectNode current() {
        Project p = active;
        ObjectNode o = Json.obj().put("id", p.id).put("name", p.name).put("saved", root != null);
        if (error != null) o.put("error", error);
        return o;
    }

    public synchronized ObjectNode list() {
        if (root != null) {
            flush();
            scan();
        } else active.stats = stats();
        ObjectNode o = Json.obj().put("saved", root != null).put("active", active.id).put("running", running());
        if (root != null) o.put("path", root.toString());
        if (error != null) o.put("error", error);
        ArrayNode l = o.putArray("items");
        projects.values().stream().sorted(Comparator.comparing((Project p) -> p != active).thenComparing(p -> -p.opened)).forEach(p -> l.add(summary(p)));
        return o;
    }

    /** The folders of a project and what is in them. */
    public ObjectNode view(String id) {
        Project p = find(id);
        ObjectNode o = summary(p);
        boolean open = p == active;
        Folder f = p.folder;
        ArrayNode l = o.putArray("folders");
        ObjectNode traffic = folder(l, f, "traffic", p.stats == null ? 0 : p.stats.path("endpoints").asInt());
        if (p.stats != null) traffic.set("items", p.stats.path("sites"));
        folder(l, f, "code", p.stats == null ? 0 : p.stats.path("code").asInt());
        List<ObjectNode> audits = open ? core.audits.index() : AuditStore.index(f, core::log);
        items(folder(l, f, "audits", audits.size()), audits);
        results(l, f, "scans", open ? core.scans.store.summaries(0) : newest(f, "scans"), "label", "status", "createdAt", "findings", "severities", "targets");
        results(l, f, "fuzz", open ? core.fuzz.store.summaries(0) : newest(f, "fuzz"), "label", "status", "createdAt", "interesting", "sent");
        List<ObjectNode> runs = new ArrayList<>();
        for (ObjectNode r : open ? core.ai.store.summaries(0) : newest(f, "ai")) {
            ObjectNode n = r.deepCopy();
            ObjectNode sev = Json.obj();
            for (JsonNode x : r.path("findings")) sev.put(x.path("severity").asText(), sev.path(x.path("severity").asText()).asInt() + 1);
            n.set("severities", sev);
            runs.add(n.put("suggested", r.path("suggestions").size()).put("saved", r.path("issueIds").size()));
        }
        results(l, f, "ai", runs, "mode", "model", "status", "createdAt", "severities", "suggested", "saved");
        o.put("bytes", Folder.size(f.path()));
        return o;
    }

    private List<ObjectNode> newest(Folder f, String sub) {
        List<ObjectNode> l = ResultStore.index(f, sub, core::log);
        java.util.Collections.reverse(l);
        return l;
    }

    private static ObjectNode folder(ArrayNode l, Folder f, String key, int count) {
        return l.addObject().put("key", key).put("count", count).put("bytes", Folder.size(f.file(key)));
    }

    private static void items(ObjectNode folder, List<ObjectNode> l) {
        folder.putArray("items").addAll(l.size() > MAX_ITEMS ? l.subList(0, MAX_ITEMS) : l);
    }

    private static void results(ArrayNode folders, Folder f, String key, List<ObjectNode> l, String... fields) {
        List<ObjectNode> out = new ArrayList<>();
        for (ObjectNode s : l.size() > MAX_ITEMS ? l.subList(0, MAX_ITEMS) : l) {
            ObjectNode n = Json.obj().put("id", s.path("id").asText());
            for (String k : fields) if (s.has(k)) n.set(k, s.get(k));
            out.add(n);
        }
        items(folder(folders, f, key, l.size()), out);
    }

    /** Shows the folder in the file manager. */
    public void reveal(String id) {
        Path p = find(id).folder.path();
        if (p == null) throw new IllegalStateException("This project is not saved");
        try {
            java.awt.Desktop.getDesktop().open(p.toFile());
        } catch (IOException | UnsupportedOperationException e) {
            throw new IllegalStateException("The folder could not be opened: " + p);
        }
    }
}
