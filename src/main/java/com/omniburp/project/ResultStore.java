package com.omniburp.project;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.io.IOException;
import java.lang.ref.SoftReference;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Results of one kind (scans, fuzzing jobs, AI runs). A result that is still being worked on stays in memory; a finished one is
 * saved in a file of its own in the project's folder and stays until the operator deletes it. Of those only the summary is kept in
 * memory, so a project may hold any number of them.
 */
public final class ResultStore<T> {
    public static final String INTERRUPTED = "Burp was closed before this finished. What was found until then is kept.";

    /** How a kind of result is described, saved and read. */
    public interface Kind<T> {
        String id(T t);

        /** What lists show: at least id, status and createdAt. */
        ObjectNode summary(T t);

        ObjectNode save(T t);

        T load(ObjectNode saved);

        /** Marks a result whose program ended before it did. */
        void interrupted(T t);
    }

    private static final class Entry<T> {
        final String id;
        /** Set while the result may still change, and for good when it could not be saved. */
        T live;
        boolean settled;
        ObjectNode summary;
        SoftReference<T> read = new SoftReference<>(null);
        /** The state written last, to skip results that did not change. */
        String written;

        Entry(String id) {
            this.id = id;
        }
    }

    private final String sub;
    private final Kind<T> kind;
    private final Consumer<String> log;
    /** Oldest first. */
    private final Map<String, Entry<T>> entries = new LinkedHashMap<>();
    private Folder folder = Folder.none();
    private long changes;

    public ResultStore(String sub, Kind<T> kind, Consumer<String> log) {
        this.sub = sub;
        this.kind = kind;
        this.log = log;
    }

    private String name(String id) {
        return sub + "/" + id + ".json";
    }

    private static String stem(String file) {
        return file.substring(0, file.length() - ".json".length());
    }

    /** Shows the results of another project. */
    public synchronized void open(Folder f) {
        if (running() > 0) throw new IllegalStateException("Something is still running");
        entries.clear();
        changes++;
        folder = f;
        List<Entry<T>> l = new ArrayList<>();
        for (ObjectNode s : index(f, sub, log)) {
            Entry<T> e = new Entry<>(s.path("id").asText());
            e.settled = true;
            e.summary = s;
            l.add(e);
        }
        for (Entry<T> e : l) entries.put(e.id, e);
        for (Entry<T> e : l) {
            if (List.of("done", "failed", "cancelled", "paused").contains(e.summary.path("status").asText())) continue;
            // the program ended while this was running
            T t = read(e);
            if (t == null) continue;
            kind.interrupted(t);
            e.live = t;
            settle(e);
        }
    }

    /** Summaries of the results saved in a project, oldest first. */
    static List<ObjectNode> index(Folder f, String sub, Consumer<String> log) {
        List<ObjectNode> l = new ArrayList<>();
        List<String> names;
        try {
            names = f.list(sub, ".json");
        } catch (IOException e) {
            log.accept("Saved results in " + sub + " could not be read: " + e.getMessage());
            return l;
        }
        for (String n : names) {
            try {
                ObjectNode s = f.summary(sub + "/" + n);
                if (s.path("id").asText().equals(stem(n))) l.add(s);
            } catch (IOException e) {
                log.accept("Saved result " + sub + "/" + n + " could not be read: " + e.getMessage());
            }
        }
        l.sort(Comparator.comparingLong(s -> s.path("createdAt").asLong()));
        return l;
    }

    public synchronized void add(T t) {
        Entry<T> e = new Entry<>(kind.id(t));
        e.live = t;
        entries.put(e.id, e);
        changes++;
        save(e, true);
    }

    /** The result does not change any more: saves it for good. Every added result must end here, also a cancelled one. */
    public synchronized void finish(T t) {
        Entry<T> e = entries.get(kind.id(t));
        if (e != null && e.live != null && !e.settled) settle(e);
    }

    /** Takes a finished result up again; it has to {@link #finish} once more. Null when there is none or it is not finished. */
    public synchronized T reopen(String id) {
        Entry<T> e = entries.get(id);
        T t = e == null || !e.settled ? null : read(e);
        if (t == null) return null;
        e.live = t;
        e.settled = false;
        e.written = null;
        changes++;
        return t;
    }

    public synchronized boolean settled(String id) {
        Entry<T> e = entries.get(id);
        return e != null && e.settled;
    }

    private void settle(Entry<T> e) {
        T t = e.live;
        changes++;
        e.settled = true;
        e.summary = kind.summary(t);
        if (!save(e, true)) return;   // keep it in memory instead
        e.live = null;
        e.read = new SoftReference<>(t);
    }

    private boolean save(Entry<T> e, boolean always) {
        if (!folder.saves()) return false;
        ObjectNode s = e.settled ? e.summary : kind.summary(e.live);
        String state = s.toString();
        if (!always && state.equals(e.written)) return true;
        try {
            ObjectNode o = Json.obj();
            o.set(Folder.SUMMARY, s);
            o.set("data", kind.save(e.live));
            if (!folder.write(name(e.id), o)) return false;
            e.written = state;
            return true;
        } catch (IOException x) {
            log.accept(e.id + " could not be saved: " + x.getMessage());
            return false;
        }
    }

    /** Changes with every change of the list or of a running result. */
    public synchronized String version() {
        StringBuilder sb = new StringBuilder().append(changes);
        for (Entry<T> e : entries.values()) if (!e.settled) sb.append(',').append(e.written == null ? 0 : e.written.hashCode());
        return sb.toString();
    }

    /** Saves the state of what is still running, so that a crash costs little. Returns how many finished results could not be saved. */
    public int flush() {
        if (!saves()) return 0;
        int unsaved = 0;
        for (Entry<T> e : snapshot()) {
            synchronized (this) {
                if (e.live != null && entries.get(e.id) == e) {
                    if (!e.settled) save(e, false);
                    else settle(e);   // could not be saved before
                    if (e.settled && e.live != null) unsaved++;
                }
            }
        }
        return unsaved;
    }

    private synchronized List<Entry<T>> snapshot() {
        return new ArrayList<>(entries.values());
    }

    private T read(Entry<T> e) {
        T t = e.live != null ? e.live : e.read.get();
        if (t != null) return t;
        try {
            JsonNode n = folder.read(name(e.id));
            if (n == null || !n.path("data").isObject()) throw new IOException("the file is missing or damaged");
            t = kind.load((ObjectNode) n.path("data"));
            e.read = new SoftReference<>(t);
            return t;
        } catch (IOException | RuntimeException x) {
            log.accept("Saved result " + name(e.id) + " could not be read: " + x.getMessage());
            return null;
        }
    }

    public synchronized T get(String id) {
        Entry<T> e = entries.get(id);
        return e == null ? null : read(e);
    }

    /** All results, newest first. Reads the saved ones, so this is for reports, not for polling. */
    public List<T> list() {
        List<T> l = new ArrayList<>();
        for (Entry<T> e : snapshot()) {
            synchronized (this) {
                T t = read(e);
                if (t != null) l.add(t);
            }
        }
        Collections.reverse(l);
        return l;
    }

    /** What is being worked on. */
    public synchronized List<T> live() {
        return entries.values().stream().filter(e -> !e.settled).map(e -> e.live).toList();
    }

    public synchronized int running() {
        int n = 0;
        for (Entry<T> e : entries.values()) if (!e.settled) n++;
        return n;
    }

    public synchronized int size() {
        return entries.size();
    }

    /** Null when there is no such result. */
    public ObjectNode summary(String id) {
        T t;
        synchronized (this) {
            Entry<T> e = entries.get(id);
            if (e == null) return null;
            if (e.settled) return e.summary;
            t = e.live;
        }
        return kind.summary(t);
    }

    /** Newest first; {@code limit} 0 returns all. */
    public List<ObjectNode> summaries(int limit) {
        List<Entry<T>> l = snapshot();
        Collections.reverse(l);
        List<ObjectNode> out = new ArrayList<>();
        for (Entry<T> e : l) {
            if (limit > 0 && out.size() >= limit && e.settled) continue;   // what runs is always part of the list
            T t;
            synchronized (this) {
                t = e.settled ? null : e.live;
            }
            out.add(t == null ? e.summary : kind.summary(t));
        }
        return out;
    }

    /** Deletes a finished result; false when there is none or it is still running. */
    public synchronized boolean delete(String id) {
        Entry<T> e = entries.get(id);
        if (e == null || !e.settled) return false;
        try {
            // whatever belongs to the result carries its name
            for (String n : folder.list(sub, "")) if (n.startsWith(id + ".")) folder.delete(sub + "/" + n);
        } catch (IOException x) {
            throw new IllegalStateException(id + " could not be deleted: " + x.getMessage());
        }
        entries.remove(id);
        changes++;
        return true;
    }

    /** Deletes everything that is finished; what only waits to be continued stays. */
    public int clear() {
        int n = 0;
        for (Entry<T> e : snapshot()) if (!(e.settled && e.summary.path("status").asText().equals("paused")) && delete(e.id)) n++;
        return n;
    }

    /** Ends what is still open when the program stops. */
    public synchronized void close() {
        for (Entry<T> e : new ArrayList<>(entries.values())) {
            if (e.live == null) continue;
            kind.interrupted(e.live);
            settle(e);
        }
    }

    /** Gives cancelled work a moment to stop, so that its last results are saved. */
    public static void await(java.util.concurrent.ExecutorService pool) {
        try {
            pool.awaitTermination(3, java.util.concurrent.TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Stores a file that belongs to a result, for example {@code ending} ".zip". */
    public boolean attach(String id, String ending, Path file) throws IOException {
        Folder f;
        synchronized (this) {
            f = folder;
        }
        return f.adopt(file, sub + "/" + id + ending);
    }

    public synchronized Path attached(String id, String ending) {
        return folder.file(sub + "/" + id + ending);
    }

    public synchronized boolean saves() {
        return folder.saves();
    }
}
