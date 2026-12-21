package com.omniburp.tools;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.settings.AppSettings;
import com.omniburp.util.Json;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Resolves external tool locations from settings and installs missing ones on request. */
public class Toolchain {
    public static final String FFUF_MODULE = "github.com/ffuf/ffuf/v2@latest";
    public static final String NUCLEI_MODULE = "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest";
    public static final String SSTIMAP_REPO = "https://github.com/vladko312/SSTImap.git";
    public static final String SQLMAP_REPO = "https://github.com/sqlmapproject/sqlmap.git";
    public static final String YSOSERIAL_URL = "https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar";

    private final AppSettings settings;
    private final ToolJobManager installs = new ToolJobManager("install", 2);
    private final Map<String, String> versions = new ConcurrentHashMap<>();

    public Toolchain(AppSettings settings) {
        this.settings = settings;
    }

    public Optional<Path> ffuf() {
        return ToolLocator.find(settings.get().ffufPath, "ffuf");
    }

    public Optional<Path> nuclei() {
        return ToolLocator.find(settings.get().nucleiPath, "nuclei");
    }

    public Optional<Path> python() {
        return ToolLocator.python(settings.get().pythonPath);
    }

    /**
     * Interpreter for a Python tool script: the tool's own virtualenv (created by Install, so its pinned dependencies never
     * touch the user's packages) when present, else the configured / detected interpreter.
     */
    public Optional<Path> pythonFor(Path script) {
        if (script != null && script.getParent() != null) {
            Path venv = script.getParent().resolve(".venv");
            for (Path p : List.of(venv.resolve("Scripts").resolve("python.exe"), venv.resolve("bin").resolve("python"))) {
                if (Files.isRegularFile(p)) return Optional.of(p);
            }
        }
        return python();
    }

    public Optional<Path> go() {
        return ToolLocator.find(null, "go");
    }

    public Optional<Path> git() {
        return ToolLocator.find(null, "git");
    }

    /** Path to sstimap.py (configured file or directory, else ~/.omniburp/tools/SSTImap). */
    public Optional<Path> sstimap() {
        return script(settings.get().sstimapPath, "SSTImap", "sstimap.py");
    }

    /** ysoserial-all.jar (configured file or directory, else ~/.omniburp/tools/ysoserial). */
    public Optional<Path> ysoserial() {
        String c = settings.get().ysoserialPath;
        List<Path> cands = new ArrayList<>();
        if (c != null && !c.isBlank()) {
            Path p = Path.of(c.trim());
            cands.add(Files.isDirectory(p) ? p.resolve("ysoserial-all.jar") : p);
        }
        cands.add(ToolLocator.toolsDir().resolve("ysoserial").resolve("ysoserial-all.jar"));
        for (Path p : cands) if (Files.isRegularFile(p)) return Optional.of(p);
        return Optional.empty();
    }

    /** Java launcher for Java tools: configured, the running JVM's own launcher, then PATH. */
    public Optional<Path> java() {
        String c = settings.get().javaPath;
        if (c != null && !c.isBlank() && Files.isRegularFile(Path.of(c.trim()))) return Optional.of(Path.of(c.trim()));
        Path own = Path.of(System.getProperty("java.home"), "bin", ToolLocator.WINDOWS ? "java.exe" : "java");
        if (Files.isRegularFile(own)) return Optional.of(own);
        return ToolLocator.find(null, "java");
    }

    /** Path to sqlmap.py (configured file or directory, else ~/.omniburp/tools/sqlmap). */
    public Optional<Path> sqlmap() {
        return script(settings.get().sqlmapPath, "sqlmap", "sqlmap.py");
    }

    private static Optional<Path> script(String configured, String dirName, String file) {
        List<Path> cands = new ArrayList<>();
        if (configured != null && !configured.isBlank()) {
            Path p = Path.of(configured.trim());
            cands.add(Files.isDirectory(p) ? p.resolve(file) : p);
        }
        cands.add(ToolLocator.toolsDir().resolve(dirName).resolve(file));
        cands.add(ToolLocator.home().resolve(dirName).resolve(file));
        for (Path p : cands) if (Files.isRegularFile(p)) return Optional.of(p);
        return Optional.empty();
    }

    public String version(String id, Path bin, List<String> args) {
        String key = id + "|" + bin;
        return versions.computeIfAbsent(key, k -> {
            List<String> cmd = new ArrayList<>();
            cmd.add(bin.toString());
            cmd.addAll(args);
            Procs.Run r = Procs.run(cmd, null, 8);
            String out = r.output().replaceAll("\\u001B\\[[;\\d]*m", "");
            for (String line : out.split("\n")) {
                String l = line.trim();
                if (l.toLowerCase().matches(".*(version|v\\d+\\.\\d+).*")) return l.length() > 80 ? l.substring(0, 80) : l;
            }
            return out.isBlank() ? "unknown" : out.trim().split("\n")[0];
        });
    }

    public ObjectNode status() {
        ObjectNode o = Json.obj();
        o.set("ffuf", entry("ffuf", ffuf(), List.of("-V")));
        o.set("nuclei", entry("nuclei", nuclei(), List.of("-version")));
        Optional<Path> py = python();
        o.set("sstimap", pyEntry(sstimap(), sstimap().flatMap(this::pythonFor).or(() -> py)));
        o.set("sqlmap", pyEntry(sqlmap(), sqlmap().flatMap(this::pythonFor).or(() -> py)));
        ObjectNode y = Json.obj();
        y.put("installed", ysoserial().isPresent() && java().isPresent());
        ysoserial().ifPresent(p -> y.put("path", p.toString()));
        java().ifPresent(p -> y.put("java", p.toString()));
        if (java().isEmpty()) y.put("hint", "Java launcher not found (set Java path)");
        o.set("ysoserial", y);
        ObjectNode g = Json.obj();
        g.put("go", go().map(Path::toString).orElse(null));
        g.put("git", git().map(Path::toString).orElse(null));
        g.put("python", py.map(Path::toString).orElse(null));
        o.set("runtimes", g);
        return o;
    }

    private ObjectNode pyEntry(Optional<Path> script, Optional<Path> py) {
        ObjectNode s = Json.obj();
        s.put("installed", script.isPresent() && py.isPresent());
        script.ifPresent(p -> s.put("path", p.toString()));
        py.ifPresent(p -> s.put("python", p.toString()));
        if (py.isEmpty()) s.put("hint", "Python interpreter not found (set Python path)");
        return s;
    }

    private ObjectNode entry(String id, Optional<Path> p, List<String> versionArgs) {
        ObjectNode e = Json.obj();
        e.put("installed", p.isPresent());
        p.ifPresent(path -> {
            e.put("path", path.toString());
            e.put("version", version(id, path, versionArgs));
        });
        return e;
    }

    public ToolJobManager installs() {
        return installs;
    }

    /** Starts an install job: ffuf / nuclei (go install), SSTImap (git clone + pip into its own venv), sqlmap (git clone), ysoserial (release jar). */
    public ToolJob install(String id) {
        return switch (id) {
            case "ffuf" -> goInstall("ffuf", FFUF_MODULE);
            case "nuclei" -> goInstall("nuclei", NUCLEI_MODULE);
            case "sstimap" -> installGit("sstimap", SSTIMAP_REPO, "SSTImap", "sstimap.py", true);
            case "sqlmap" -> installGit("sqlmap", SQLMAP_REPO, "sqlmap", "sqlmap.py", false);
            case "ysoserial" -> installYsoserial();
            default -> throw new IllegalArgumentException("Unknown tool: " + id);
        };
    }

    private ToolJob goInstall(String id, String module) {
        Path goBin = go().orElseThrow(() -> new IllegalStateException("Go toolchain not found on PATH — install Go first"));
        return installs.submit("install", "install " + id, job -> {
            List<String> cmd = List.of(goBin.toString(), "install", "-v", module);
            job.command = Procs.display(cmd);
            Process p = Procs.stream(cmd, null, job::addLog, job::addLog);
            job.process = p;
            int exit = p.waitFor();
            versions.clear();
            if (exit != 0) {
                job.status = "failed";
                job.error = "go install exited with " + exit;
            } else {
                job.addLog("Installed " + id + " → " + (id.equals("ffuf") ? ffuf() : nuclei()).map(Path::toString).orElse("(not found on PATH; check GOPATH/bin)"));
            }
        });
    }

    private ToolJob installYsoserial() {
        return installs.submit("install", "install ysoserial", job -> {
            Path dir = ToolLocator.toolsDir().resolve("ysoserial");
            Files.createDirectories(dir);
            Path jar = dir.resolve("ysoserial-all.jar");
            Path tmp = dir.resolve("ysoserial-all.jar.part");
            job.command = "GET " + YSOSERIAL_URL;
            job.addLog("Downloading " + YSOSERIAL_URL);
            java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
                    .followRedirects(java.net.http.HttpClient.Redirect.NORMAL).connectTimeout(java.time.Duration.ofSeconds(20)).build();
            java.net.http.HttpResponse<Path> r = client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(YSOSERIAL_URL))
                    .timeout(java.time.Duration.ofMinutes(5)).header("User-Agent", "OmniBurp").build(), java.net.http.HttpResponse.BodyHandlers.ofFile(tmp));
            byte[] head = new byte[2];
            try (var in = Files.newInputStream(tmp)) {
                if (in.read(head) != 2) head = new byte[2];
            }
            if (r.statusCode() != 200 || head[0] != 'P' || head[1] != 'K' || Files.size(tmp) < 1_000_000) {
                Files.deleteIfExists(tmp);
                job.status = "failed";
                job.error = "Download failed (HTTP " + r.statusCode() + " or not a jar)";
                return;
            }
            Files.move(tmp, jar, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            job.addLog("Installed ysoserial → " + jar + " (" + Files.size(jar) / 1024 + " KiB)");
            if (java().isEmpty()) job.warn("No Java launcher found — set the Java path in Settings");
        });
    }

    private ToolJob installGit(String id, String repo, String dirName, String script, boolean pipRequirements) {
        Path gitBin = git().orElseThrow(() -> new IllegalStateException("git not found on PATH"));
        return installs.submit("install", "install " + id, job -> {
            Path dir = ToolLocator.toolsDir().resolve(dirName);
            Files.createDirectories(dir.getParent());
            if (!Files.exists(dir.resolve(script))) {
                List<String> clone = List.of(gitBin.toString(), "clone", "--depth", "1", repo, dir.toString());
                job.command = Procs.display(clone);
                Process p = Procs.stream(clone, null, job::addLog, job::addLog);
                job.process = p;
                if (p.waitFor() != 0) {
                    job.status = "failed";
                    job.error = "git clone failed";
                    return;
                }
            } else {
                job.addLog(dirName + " already present at " + dir);
            }
            Optional<Path> py = python();
            if (py.isEmpty()) {
                job.warn("Python not found — set the Python path in Settings" + (pipRequirements
                        ? ", then run: python -m pip install -r " + dir.resolve("requirements.txt") : ""));
                return;
            }
            if (pipRequirements && Files.exists(dir.resolve("requirements.txt"))) {
                // Isolated virtualenv: tools pin old library versions (SSTImap pins requests 2.27) that must not replace the user's.
                Path venv = dir.resolve(".venv");
                if (!Files.isDirectory(venv)) {
                    List<String> mk = List.of(py.get().toString(), "-m", "venv", venv.toString());
                    job.addLog("$ " + Procs.display(mk));
                    Process p1 = Procs.stream(mk, dir, job::addLog, job::addLog);
                    job.process = p1;
                    if (p1.waitFor() != 0) {
                        job.status = "failed";
                        job.error = "python -m venv failed (is the venv module available?)";
                        return;
                    }
                }
                Path vpy = pythonFor(dir.resolve(script)).orElseThrow();
                List<String> pip = List.of(vpy.toString(), "-m", "pip", "install", "--disable-pip-version-check", "-r", dir.resolve("requirements.txt").toString());
                job.addLog("$ " + Procs.display(pip));
                Process p2 = Procs.stream(pip, dir, job::addLog, job::addLog);
                job.process = p2;
                if (p2.waitFor() != 0) job.warn("pip install returned non-zero; " + dirName + " may miss dependencies");
            }
            job.addLog("Installed " + id + " → " + dir.resolve(script));
        });
    }

    public void shutdown() {
        installs.shutdown();
    }
}
