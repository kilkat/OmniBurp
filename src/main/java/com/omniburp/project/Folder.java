package com.omniburp.project;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * The folder of one project. Everything that is saved goes through it, so that the folder can be renamed or deleted while other
 * threads have something to write. Names are relative, such as {@code scans/scan-1.json}.
 */
public final class Folder {
    /** What a list needs to know stands first in a file and can be read without the rest. */
    static final String SUMMARY = "summary";

    private final ReadWriteLock lock = new ReentrantReadWriteLock();
    private volatile Path path;

    @FunctionalInterface
    private interface Io<T> {
        T run(Path root) throws IOException;
    }

    public Folder(Path path) {
        this.path = path;
    }

    /** Saves nothing: results stay in memory. */
    public static Folder none() {
        return new Folder(null);
    }

    /** Null when nothing is saved. */
    public Path path() {
        return path;
    }

    public boolean saves() {
        return path != null;
    }

    private <T> T using(T without, Io<T> action) throws IOException {
        lock.readLock().lock();
        try {
            Path p = path;
            return p == null ? without : action.run(p);
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Writes a file completely or not at all. Returns false when this folder saves nothing. */
    public boolean write(String name, Object json) throws IOException {
        return using(false, root -> {
            Path p = root.resolve(name), tmp = p.resolveSibling(p.getFileName() + ".tmp");
            Files.createDirectories(p.getParent());
            // not Files.newOutputStream: that one gives up when its thread was interrupted, as cancelled jobs are
            try (OutputStream out = new FileOutputStream(tmp.toFile())) {
                Json.MAPPER.writeValue(out, json);
            }
            replace(tmp, p);
            return true;
        });
    }

    /** Takes over a finished file from elsewhere. */
    boolean adopt(Path file, String name) throws IOException {
        return using(false, root -> {
            Path p = root.resolve(name);
            Files.createDirectories(p.getParent());
            replace(file, p);
            return true;
        });
    }

    /** Virus scanners and indexers hold a new file for a moment on Windows. */
    private static void replace(Path from, Path to) throws IOException {
        for (int i = 0; ; i++) {
            try {
                Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (AccessDeniedException e) {
                if (i >= 5) throw e;
                pause(40L << i);
            }
        }
    }

    private static void pause(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Null when there is no such file. */
    public JsonNode read(String name) throws IOException {
        return using(null, root -> {
            Path p = root.resolve(name);
            return Files.isRegularFile(p) ? Json.MAPPER.readTree(p.toFile()) : null;
        });
    }

    /** The summary at the start of a result file, without reading the rest. */
    ObjectNode summary(String name) throws IOException {
        return using(null, root -> {
            try (JsonParser p = Json.MAPPER.getFactory().createParser(root.resolve(name).toFile())) {
                if (p.nextToken() != JsonToken.START_OBJECT || !SUMMARY.equals(p.nextFieldName()) || p.nextToken() != JsonToken.START_OBJECT) throw new IOException("not a saved result");
                return Json.MAPPER.readTree(p);
            }
        });
    }

    public void delete(String name) throws IOException {
        using(null, root -> Files.deleteIfExists(root.resolve(name)));
    }

    /** Names of the files in a subfolder that end with {@code ending}. */
    public List<String> list(String sub, String ending) throws IOException {
        return using(List.of(), root -> {
            Path d = root.resolve(sub);
            if (!Files.isDirectory(d)) return List.of();
            try (var l = Files.list(d)) {
                return l.map(x -> x.getFileName().toString()).filter(n -> n.endsWith(ending)).sorted().toList();
            }
        });
    }

    /** Where a file is, for readers that need the file itself; null when nothing is saved. */
    public Path file(String name) {
        Path p = path;
        return p == null ? null : p.resolve(name);
    }

    /** Deletes a subfolder with everything in it. */
    public void clear(String sub) throws IOException {
        using(null, root -> {
            deleteTree(root.resolve(sub));
            return null;
        });
    }

    void rename(Path to) throws IOException {
        lock.writeLock().lock();
        try {
            for (int i = 0; ; i++) {
                try {
                    Files.move(path, to);
                    break;
                } catch (AccessDeniedException e) {
                    if (i >= 4) throw e;
                    pause(60L << i);
                }
            }
            path = to;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** From now on nothing is written here any more. */
    void close() {
        lock.writeLock().lock();
        try {
            path = null;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** Deletes a folder; links are removed, not followed. Fails when something is left. */
    static void deleteTree(Path dir) throws IOException {
        for (int i = 0; ; i++) {
            if (!Files.exists(dir)) return;
            List<Path> all = new ArrayList<>();
            try (var w = Files.walk(dir)) {
                w.sorted(Comparator.reverseOrder()).forEach(all::add);
            }
            IOException last = null;
            for (Path p : all) {
                try {
                    Files.deleteIfExists(p);
                } catch (DirectoryNotEmptyException e) {
                    if (last == null) last = e;
                } catch (IOException e) {
                    last = e;
                }
            }
            if (last == null) return;
            if (i >= 4) throw last;
            pause(60L << i);
        }
    }

    /** Bytes in a file or folder. */
    static long size(Path p) {
        if (p == null || !Files.exists(p)) return 0;
        try (var w = Files.walk(p)) {
            return w.mapToLong(f -> {
                try {
                    return Files.isRegularFile(f) ? Files.size(f) : 0;
                } catch (IOException e) {
                    return 0;
                }
            }).sum();
        } catch (IOException | java.io.UncheckedIOException e) {
            return 0;
        }
    }
}
