package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.scan.checks.ToolRunner;
import com.omniburp.settings.AppSettings;
import com.omniburp.tools.Procs;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Starts AI runs: launches the chosen CLI against OmniBurp's MCP server, watches its limits and collects its results. */
public final class AiOrchestrator {
    private static final int MAX_RUNS = 20;

    private final OmniBurpCore core;
    private final AiTools tools;
    private final McpServer mcp;
    private final Map<String, AiProvider> providers = new LinkedHashMap<>();
    private final Map<String, AiRun> runs = Collections.synchronizedMap(new LinkedHashMap<>());
    private final ExecutorService pool = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "omniburp-ai");
        t.setDaemon(true);
        return t;
    });
    /** Shortened by tests. */
    long minuteMs = 60_000;
    private ArrayNode described;
    private String describedFor;

    public AiOrchestrator(OmniBurpCore core) {
        this.core = core;
        this.tools = new AiTools(core);
        this.mcp = new McpServer(tools, () -> {
            synchronized (runs) {
                return new ArrayList<>(runs.values());
            }
        });
        for (AiProvider p : List.of(new ClaudeProvider(), new CodexProvider())) providers.put(p.id(), p);
    }

    private String configured(AiProvider p) {
        AppSettings.Data s = core.settings.get();
        return p.id().equals("claude") ? s.claudePath : s.codexPath;
    }

    /** Installed CLIs with version, sign-in state and models. Cached: asking takes a few seconds. */
    public synchronized ArrayNode providers(boolean refresh) {
        AppSettings.Data s = core.settings.get();
        String key = s.claudePath + "\n" + s.codexPath;
        if (described == null || refresh || !key.equals(describedFor)) {
            List<CompletableFuture<ObjectNode>> l = providers.values().stream().map(p -> CompletableFuture.supplyAsync(() -> p.describe(configured(p)))).toList();
            described = Json.arr();
            l.forEach(f -> described.add(f.join()));
            describedFor = key;
        }
        return described;
    }

    public AiRun submit(JsonNode b) {
        AppSettings.Data s = core.settings.get();
        AiProvider p = providers.get(b.path("provider").asText(s.aiProvider));
        if (p == null) throw new IllegalArgumentException("provider must be claude or codex");
        if (!b.path("authorized").asBoolean(false)) throw new IllegalArgumentException("Confirm that you are authorized to test the selected targets");
        boolean claude = p.id().equals("claude");
        AiRun r = new AiRun();
        r.provider = p.id();
        r.providerName = p.name();
        r.model = b.path("model").asText(claude ? s.aiClaudeModel : s.aiCodexModel).trim();
        // also keeps option-like values such as "--flag" off the command line
        if (!r.model.matches("[A-Za-z0-9][A-Za-z0-9._:/@\\[\\]-]{0,120}")) throw new IllegalArgumentException("Invalid model name");
        r.effort = b.path("effort").asText(claude ? s.aiClaudeEffort : s.aiCodexEffort).trim();
        if (!r.effort.matches("[a-z]{0,12}")) throw new IllegalArgumentException("Invalid effort");
        AiProvider.Model m = p.models().stream().filter(x -> x.id().equals(r.model)).findFirst().orElse(null);
        if (m != null && !m.efforts().contains(r.effort)) r.effort = "";
        r.program = claude ? "" : b.path("program").asText(s.aiCodexProgram).trim();
        if (!r.program.isEmpty() && !CodexProvider.PROGRAMS.contains(r.program)) throw new IllegalArgumentException("program must be one of " + CodexProvider.PROGRAMS);
        if (r.program.isEmpty() && m != null && !m.programs().isEmpty() && !m.programs().contains("standard")) r.program = m.programs().get(0);
        r.goal = Text.truncate(b.path("goal").asText("").trim(), 8000);
        r.lang = b.path("lang").asText("en").equals("ko") ? "ko" : "en";
        r.maxRequests = Math.max(1, b.path("maxRequests").asInt(s.aiMaxRequests));
        r.maxMinutes = Math.max(1, Math.min(600, b.path("maxMinutes").asInt(s.aiMaxMinutes)));
        r.allowDestructive = b.path("allowDestructive").asBoolean(false);
        r.allowExternal = b.path("allowExternal").asBoolean(true);
        r.redact = b.path("redact").asBoolean(s.aiRedact);
        r.redactor = new Redactor(r.redact);
        if (!b.path("endpointIds").isEmpty()) {
            r.endpointIds = new LinkedHashSet<>();
            b.path("endpointIds").forEach(n -> r.endpointIds.add(n.asText()));
        }
        r.targets = tools.targets(r).size();
        if (r.targets == 0) {
            throw new IllegalArgumentException(r.endpointIds != null ? "None of the selected endpoints exists any more"
                    : "Nothing in the target scope has been captured. Set a scope in Burp and browse the target, or select endpoints.");
        }
        Path bin = p.locate(configured(p)).orElseThrow(() -> new IllegalStateException(p.name() + " was not found. Install it, or set its path in Settings."));

        ObjectNode remember = Json.obj().put("aiProvider", r.provider).put("aiMaxRequests", r.maxRequests).put("aiMaxMinutes", r.maxMinutes).put("aiRedact", r.redact);
        remember.put(claude ? "aiClaudeModel" : "aiCodexModel", r.model).put(claude ? "aiClaudeEffort" : "aiCodexEffort", r.effort);
        if (!claude) remember.put("aiCodexProgram", b.path("program").asText(s.aiCodexProgram).trim());
        core.settings.update(remember);

        synchronized (runs) {
            runs.put(r.id, r);
            var it = runs.values().iterator();
            while (runs.size() > MAX_RUNS && it.hasNext()) if (it.next().finished()) it.remove();
        }
        pool.submit(() -> run(r, p, bin));
        return r;
    }

    private void run(AiRun r, AiProvider p, Path bin) {
        if (r.cancelled) return;
        Path dir = null;
        r.startedAt = System.currentTimeMillis();
        r.status = "running";
        try {
            dir = Files.createTempDirectory("omniburp-ai-");
            List<String> cmd = p.command(bin, new AiProvider.Launch(r.model, r.effort, r.program, mcp.url(), dir));
            r.command = Procs.display(cmd);
            String[] failure = new String[1];
            StringBuilder stderr = new StringBuilder();
            AiProvider.Sink sink = new AiProvider.Sink() {
                @Override
                public void text(String s) {
                    if (!s.isBlank()) r.event("text", s);
                }

                @Override
                public void result(String s) {
                    if (!s.isBlank()) r.summary = s;
                }

                @Override
                public void info(String s) {
                    if (!s.isBlank()) r.event("info", s);
                }

                @Override
                public void error(String s) {
                    failure[0] = s;
                }

                @Override
                public void usage(ObjectNode u) {
                    r.usage = u;
                }
            };
            Process proc = Procs.converse(cmd, dir, env -> {
                p.environment(env);
                env.put(AiProvider.TOKEN_ENV, r.token);
            }, AiPrompt.build(r, tools.targets(r)), line -> {
                JsonNode n = Json.tryTree(line);
                if (n != null) p.parse(n, sink);
                else if (!line.isBlank()) synchronized (stderr) {
                    append(stderr, line);
                }
            }, line -> {
                synchronized (stderr) {
                    append(stderr, line);
                }
            });
            r.process = proc;
            long deadline = r.startedAt + r.maxMinutes * minuteMs;
            while (!proc.waitFor(300, TimeUnit.MILLISECONDS)) {
                if (r.limitReached == null && System.currentTimeMillis() > deadline) {
                    r.limitReached = "time";
                    r.cancelled = true;
                }
                if (r.limitReached == null && tools.used(r) >= r.maxRequests) {
                    // checked here because a scan's size is not known in advance; the model may still report, only the traffic stops
                    r.limitReached = "requests";
                    tools.stopJobs(r);
                }
                if (r.cancelled) break;
            }
            if (r.cancelled) Procs.kill(proc);
            proc.waitFor(5, TimeUnit.SECONDS);
            Thread.sleep(150);   // let the output readers finish
            if (r.cancelled) {
                r.status = "time".equals(r.limitReached) ? "done" : "cancelled";
            } else if (failure[0] != null || proc.exitValue() != 0) {
                r.status = "failed";
                String err;
                synchronized (stderr) {
                    err = stderr.toString().trim();
                }
                r.error = explain(p, bin, failure[0] != null ? failure[0] : "exit code " + proc.exitValue() + (err.isEmpty() ? "" : ": " + err));
            } else {
                r.status = "done";
                if (r.toolCalls.get() == 0) r.event("info", "The model finished without using any tool, so nothing was tested.");
            }
        } catch (Throwable t) {
            r.status = r.cancelled ? "cancelled" : "failed";
            r.error = t.getMessage() == null ? t.toString() : t.getMessage();
        } finally {
            tools.stopJobs(r);
            r.finishedAt = System.currentTimeMillis();
            r.process = null;
            if (dir != null) ToolRunner.deleteTree(dir);
        }
    }

    private static void append(StringBuilder sb, String line) {
        sb.append(line).append('\n');
        if (sb.length() > 4000) sb.delete(0, sb.length() - 4000);
    }

    private static String explain(AiProvider p, Path bin, String msg) {
        String l = msg.toLowerCase(java.util.Locale.ROOT);
        if (l.contains("not logged in") || l.contains("please run /login") || l.contains("authentication") || l.contains("401")) {
            return p.name() + " is not signed in. Run this in a terminal once, then start again: " + p.signIn(bin) + " (" + Text.truncate(msg, 300) + ")";
        }
        return Text.truncate(msg, 3000);
    }

    public AiRun get(String id) {
        return runs.get(id);
    }

    /** A run with the timeline events that changed after {@code since}. */
    public ObjectNode view(AiRun r, int since) {
        return r.view(since).put("requests", tools.used(r));
    }

    /** All runs, newest first, without their timelines. */
    public ArrayNode summaries() {
        ArrayNode a = Json.arr();
        List<AiRun> l;
        synchronized (runs) {
            l = new ArrayList<>(runs.values());
        }
        Collections.reverse(l);
        for (AiRun r : l) {
            a.add(view(r, Integer.MAX_VALUE));
        }
        return a;
    }

    public boolean cancel(String id) {
        AiRun r = runs.get(id);
        if (r == null) return false;
        r.cancelled = true;
        if (r.status.equals("queued")) r.status = "cancelled";
        tools.stopJobs(r);
        return true;
    }

    public void clearFinished() {
        synchronized (runs) {
            runs.values().removeIf(AiRun::finished);
        }
    }

    public void shutdown() {
        synchronized (runs) {
            for (AiRun r : runs.values()) {
                r.cancelled = true;
                Procs.kill(r.process);
            }
        }
        pool.shutdownNow();
        mcp.stop();
    }
}
