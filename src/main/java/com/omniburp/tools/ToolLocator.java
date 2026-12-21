package com.omniburp.tools;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Locates external tool binaries: configured path, PATH, Go bin dirs, OmniBurp tools dir. */
public final class ToolLocator {
    public static final boolean WINDOWS = System.getProperty("os.name", "").toLowerCase().contains("win");

    private ToolLocator() {}

    public static Path home() {
        return Path.of(System.getProperty("user.home"));
    }

    /** OmniBurp's own tool directory (~/.omniburp/tools). */
    public static Path toolsDir() {
        return home().resolve(".omniburp").resolve("tools");
    }

    public static List<Path> searchDirs() {
        List<Path> dirs = new ArrayList<>();
        String path = System.getenv("PATH");
        if (path != null) {
            for (String p : path.split(File.pathSeparator)) {
                if (!p.isBlank()) {
                    try {
                        dirs.add(Path.of(p.trim().replace("\"", "")));
                    } catch (Exception ignored) {
                        // invalid PATH entry
                    }
                }
            }
        }
        String gopath = System.getenv("GOPATH");
        if (gopath != null && !gopath.isBlank()) dirs.add(Path.of(gopath, "bin"));
        dirs.add(home().resolve("go").resolve("bin"));
        dirs.add(toolsDir().resolve("bin"));
        if (WINDOWS) dirs.add(Path.of("C:\\Program Files\\Go\\bin"));
        else {
            dirs.add(Path.of("/usr/local/go/bin"));
            dirs.add(Path.of("/usr/local/bin"));
            dirs.add(Path.of("/opt/homebrew/bin"));
        }
        return dirs;
    }

    /** Finds an executable by configured path or name. */
    public static Optional<Path> find(String configured, String name) {
        if (configured != null && !configured.isBlank()) {
            Path p = Path.of(configured.trim());
            if (Files.isRegularFile(p)) return Optional.of(p);
        }
        for (Path d : searchDirs()) {
            for (String n : candidates(name)) {
                Path p = d.resolve(n);
                if (Files.isRegularFile(p) && !isWindowsStoreStub(p)) return Optional.of(p);
            }
        }
        return Optional.empty();
    }

    private static List<String> candidates(String name) {
        return WINDOWS ? List.of(name + ".exe", name + ".cmd", name + ".bat") : List.of(name);
    }

    /** The Microsoft Store "python.exe" alias is a 0-byte reparse point that opens the Store. */
    public static boolean isWindowsStoreStub(Path p) {
        if (!WINDOWS) return false;
        String s = p.toString().toLowerCase();
        if (!s.contains("windowsapps")) return false;
        try {
            return Files.size(p) == 0;
        } catch (Exception e) {
            return true;
        }
    }

    /** Finds a Python interpreter (configured, then python3/python/py). */
    public static Optional<Path> python(String configured) {
        if (configured != null && !configured.isBlank()) {
            Path p = Path.of(configured.trim());
            if (Files.isRegularFile(p)) return Optional.of(p);
        }
        for (String n : List.of("python3", "python", "py")) {
            Optional<Path> p = find(null, n);
            if (p.isPresent()) return p;
        }
        return Optional.empty();
    }
}
