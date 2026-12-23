package com.omniburp.tools;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Process helpers. */
public final class Procs {
    private Procs() {}

    /** Result of a short-lived process run. */
    public record Run(int exit, String output, boolean timedOut) {}

    /** Runs a command, merging stderr into stdout, with a timeout. */
    public static Run run(List<String> cmd, Path cwd, long timeoutSec) {
        return run(cmd, cwd, env -> { }, timeoutSec);
    }

    public static Run run(List<String> cmd, Path cwd, Consumer<java.util.Map<String, String>> env, long timeoutSec) {
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
            env.accept(pb.environment());
            if (cwd != null) pb.directory(cwd.toFile());
            Process p = pb.start();
            p.getOutputStream().close();
            StringBuilder sb = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        synchronized (sb) {
                            if (sb.length() < 200_000) sb.append(line).append('\n');
                        }
                    }
                } catch (Exception ignored) {
                    // stream closed
                }
            }, "omniburp-proc-reader");
            reader.setDaemon(true);
            reader.start();
            boolean done = p.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!done) {
                p.descendants().forEach(ProcessHandle::destroyForcibly);
                p.destroyForcibly();
            }
            reader.join(2000);
            synchronized (sb) {
                return new Run(done ? p.exitValue() : -1, sb.toString(), !done);
            }
        } catch (Exception e) {
            return new Run(-1, String.valueOf(e.getMessage()), false);
        }
    }

    /** Result of a process whose stdout is captured as raw bytes (stderr as text). */
    public record Capture(int exit, byte[] stdout, String stderr, boolean timedOut) {}

    /** Runs a command capturing stdout as binary (for tools that emit a payload on stdout) and stderr as text. */
    public static Capture capture(List<String> cmd, Path cwd, long timeoutSec) {
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            if (cwd != null) pb.directory(cwd.toFile());
            Process p = pb.start();
            p.getOutputStream().close();
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
            StringBuilder err = new StringBuilder();
            Thread out = new Thread(() -> {
                try (var in = p.getInputStream()) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) >= 0 && bytes.size() < 8_000_000) bytes.write(buf, 0, n);
                } catch (Exception ignored) {
                    // stream closed
                }
            }, "omniburp-capture-out");
            Thread errT = new Thread(() -> {
                try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getErrorStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = r.readLine()) != null) synchronized (err) {
                        if (err.length() < 100_000) err.append(line).append('\n');
                    }
                } catch (Exception ignored) {
                    // stream closed
                }
            }, "omniburp-capture-err");
            out.setDaemon(true);
            errT.setDaemon(true);
            out.start();
            errT.start();
            boolean done = p.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!done) {
                p.descendants().forEach(ProcessHandle::destroyForcibly);
                p.destroyForcibly();
            }
            out.join(2000);
            errT.join(2000);
            synchronized (err) {
                return new Capture(done ? p.exitValue() : -1, bytes.toByteArray(), err.toString(), !done);
            }
        } catch (Exception e) {
            return new Capture(-1, new byte[0], String.valueOf(e.getMessage()), false);
        }
    }

    /** Starts a process and streams each stdout/stderr line to the consumers on daemon threads. */
    /**
     * Explains a launch that Windows refused because of an application control policy (Smart App Control, WDAC, AppLocker, group
     * policy); null for any other message. Such a policy is the machine owner's decision, so nothing here tries another way in.
     */
    public static String blocked(String message) {
        return message == null || !message.matches("(?s).*error=(4551|1260|4556)\\b.*") ? null
                : "Windows application control on this computer blocked the program. Whoever manages the computer can allow it; OmniBurp does not work around the policy.";
    }

    public static Process stream(List<String> cmd, Path cwd, Consumer<String> stdout, Consumer<String> stderr) throws Exception {
        return stream(cmd, cwd, java.util.Map.of(), stdout, stderr);
    }

    public static Process stream(List<String> cmd, Path cwd, java.util.Map<String, String> env,
                                 Consumer<String> stdout, Consumer<String> stderr) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().putAll(env);
        if (cwd != null) pb.directory(cwd.toFile());
        Process p = pb.start();
        p.getOutputStream().close();
        pump(p.getInputStream(), stdout, "omniburp-stdout");
        pump(p.getErrorStream(), stderr, "omniburp-stderr");
        return p;
    }

    /** Starts a process, writes {@code stdin} to it and streams its output lines. {@code env} edits the inherited environment. */
    public static Process converse(List<String> cmd, Path cwd, Consumer<java.util.Map<String, String>> env, String stdin,
                                   Consumer<String> stdout, Consumer<String> stderr) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        env.accept(pb.environment());
        if (cwd != null) pb.directory(cwd.toFile());
        Process p = pb.start();
        pump(p.getInputStream(), stdout, "omniburp-stdout");
        pump(p.getErrorStream(), stderr, "omniburp-stderr");
        try (var o = p.getOutputStream()) {
            o.write(stdin.getBytes(StandardCharsets.UTF_8));
        } catch (java.io.IOException ignored) {
            // the process ended before reading its input; its output says why
        }
        return p;
    }

    private static void pump(java.io.InputStream in, Consumer<String> sink, String name) {
        Thread t = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    try {
                        sink.accept(line);
                    } catch (RuntimeException ignored) {
                        // keep pumping
                    }
                }
            } catch (Exception ignored) {
                // stream closed
            }
        }, name);
        t.setDaemon(true);
        t.start();
    }

    public static void kill(Process p) {
        if (p == null) return;
        p.descendants().forEach(ProcessHandle::destroyForcibly);
        p.destroyForcibly();
    }

    /** Renders a command for display (quotes args containing spaces). */
    public static String display(List<String> cmd) {
        List<String> out = new ArrayList<>();
        for (String c : cmd) out.add(c.contains(" ") || c.isEmpty() ? "\"" + c + "\"" : c);
        return String.join(" ", out);
    }
}
