package com.omniburp.lab;

import com.omniburp.tools.Procs;
import com.omniburp.tools.ToolLocator;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** A lab target written in another language (Python / Node), started as a child process from a bundled script. */
public final class ExternalLab implements AutoCloseable {
    private final Process process;
    private final int port;
    private final List<String> output = new ArrayList<>();

    private ExternalLab(Process process, int port) {
        this.process = process;
        this.port = port;
    }

    public int port() {
        return port;
    }

    public String base() {
        return "http://127.0.0.1:" + port;
    }

    /** Starts py_lab.py with the given interpreter (needs jinja2). Empty when it cannot run here. */
    public static Optional<ExternalLab> python(Optional<Path> python) {
        if (python.isEmpty()) return Optional.empty();
        try {
            if (Procs.run(List.of(python.get().toString(), "-c", "import jinja2"), null, 30).exit() != 0) return Optional.empty();
            return Optional.of(start(List.of(python.get().toString(), "-u", script("py_lab.py").toString())));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /** Starts pp_lab.js with Node.js. Empty when node is not installed. */
    public static Optional<ExternalLab> node() {
        Optional<Path> node = ToolLocator.find("", "node");
        if (node.isEmpty()) {
            Path win = Path.of("C:\\Program Files\\nodejs\\node.exe");
            if (Files.isRegularFile(win)) node = Optional.of(win);
        }
        if (node.isEmpty()) return Optional.empty();
        try {
            return Optional.of(start(List.of(node.get().toString(), script("pp_lab.js").toString())));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private static Path script(String name) throws IOException {
        Path dir = Files.createTempDirectory("omniburp-lab");
        dir.toFile().deleteOnExit();
        Path p = dir.resolve(name);
        try (InputStream in = ExternalLab.class.getResourceAsStream("/lab/" + name)) {
            if (in == null) throw new IOException("missing resource /lab/" + name);
            Files.copy(in, p, StandardCopyOption.REPLACE_EXISTING);
        }
        p.toFile().deleteOnExit();
        return p;
    }

    private static ExternalLab start(List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        CompletableFuture<Integer> ready = CompletableFuture.supplyAsync(() -> {
            try {
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.startsWith("READY ")) return Integer.parseInt(line.substring(6).trim());
                }
            } catch (IOException ignored) {
                // process died
            }
            return -1;
        });
        int port;
        try {
            port = ready.get(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            p.destroyForcibly();
            throw new IOException("lab did not start: " + cmd, e);
        }
        if (port <= 0) {
            p.destroyForcibly();
            throw new IOException("lab exited: " + cmd);
        }
        ExternalLab lab = new ExternalLab(p, port);
        Thread drain = new Thread(() -> {
            try {
                String line;
                while ((line = r.readLine()) != null) {
                    synchronized (lab.output) {
                        if (lab.output.size() < 500) lab.output.add(line);
                    }
                }
            } catch (IOException ignored) {
                // closed
            }
        }, "lab-output");
        drain.setDaemon(true);
        drain.start();
        return lab;
    }

    @Override
    public void close() {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
    }
}
