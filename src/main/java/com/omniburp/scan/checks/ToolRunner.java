package com.omniburp.scan.checks;

import com.omniburp.scan.ScanContext;
import com.omniburp.tools.Procs;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** Runs an external tool for a check: logs the command, streams output, honours cancellation. */
final class ToolRunner {
    private ToolRunner() {}

    static int run(ScanContext ctx, List<String> cmd, Path cwd, Map<String, String> env, Consumer<String> stdout) throws Exception {
        ctx.command(Procs.display(cmd));
        Process p = Procs.stream(cmd, cwd, env == null ? Map.of() : env, line -> stdout.accept(stripAnsi(line)), line -> ctx.log(stripAnsi(line)));
        ctx.track(p);
        try {
            int exit = p.waitFor();
            Thread.sleep(150); // let the stream readers drain
            return exit;
        } finally {
            ctx.untrack(p);
        }
    }

    static String stripAnsi(String s) {
        return s == null ? "" : s.replaceAll("\\u001B\\[[;\\d]*[A-Za-z]", "");
    }

    static void deleteTree(Path dir) {
        if (dir == null) return;
        try (var w = Files.walk(dir)) {
            w.sorted(Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
        } catch (Exception ignored) {
            // best effort
        }
    }
}
