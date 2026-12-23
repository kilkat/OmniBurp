package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.CodeUnits;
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
import java.util.concurrent.atomic.AtomicReference;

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
    private final AiWatcher watcher;

    public AiOrchestrator(OmniBurpCore core) {
        this.core = core;
        this.tools = new AiTools(core);
        this.mcp = new McpServer(tools, () -> {
            synchronized (runs) {
                return new ArrayList<>(runs.values());
            }
        });
        for (AiProvider p : List.of(new ClaudeProvider(), new CodexProvider())) providers.put(p.id(), p);
        this.watcher = new AiWatcher(core, this);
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
        return submit(b, false);
    }

    private static void pause(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** The operator's own audit instructions: a Markdown file, or a skill folder with SKILL.md and further Markdown files. */
    static String guide(String path) {
        if (Text.blank(path)) return "";
        try {
            Path p = Path.of(path.trim().replaceAll("^\"|\"$", ""));
            if (!Files.isDirectory(p)) return Text.truncate(Files.readString(p), 60_000);
            StringBuilder sb = new StringBuilder();
            List<Path> l;
            try (var w = Files.walk(p, 3)) {
                l = new ArrayList<>(w.filter(x -> x.toString().toLowerCase(java.util.Locale.ROOT).endsWith(".md") && Files.isRegularFile(x)).sorted().toList());
            }
            l.sort(java.util.Comparator.comparing(x -> !x.getFileName().toString().equalsIgnoreCase("SKILL.md")));
            for (Path x : l) {
                if (sb.length() >= 60_000) break;
                sb.append("### ").append(p.relativize(x)).append("\n").append(Files.readString(x)).append("\n\n");
            }
            if (sb.length() == 0) throw new IllegalArgumentException("The audit guide folder contains no Markdown file: " + path);
            return Text.truncate(sb.toString(), 60_000);
        } catch (java.io.IOException | java.nio.file.InvalidPathException e) {
            throw new IllegalArgumentException("The audit guide could not be read: " + path);
        }
    }

    AiRun submit(JsonNode b, boolean auto) {
        AppSettings.Data s = core.settings.get();
        AiProvider p = providers.get(b.path("provider").asText(s.aiProvider));
        if (p == null) throw new IllegalArgumentException("provider must be claude or codex");
        if (!b.path("authorized").asBoolean(false)) throw new IllegalArgumentException("Confirm that you are authorized to test the selected targets");
        boolean claude = p.id().equals("claude");
        AiRun r = new AiRun();
        r.provider = p.id();
        r.providerName = p.name();
        r.model = b.path("model").asText(claude ? s.aiClaudeModel : s.aiCodexModel).trim();
        if (r.model.isEmpty()) r.model = p.models().get(0).id();
        // also keeps option-like values such as "--flag" off the command line
        if (!r.model.matches("[A-Za-z0-9][A-Za-z0-9._:/@\\[\\]-]{0,120}")) throw new IllegalArgumentException("Invalid model name");
        r.effort = b.path("effort").asText(claude ? s.aiClaudeEffort : s.aiCodexEffort).trim();
        if (!r.effort.matches("[a-z]{0,12}")) throw new IllegalArgumentException("Invalid effort");
        AiProvider.Model m = p.models().stream().filter(x -> x.id().equals(r.model)).findFirst().orElse(null);
        if (m != null && !m.efforts().contains(r.effort)) r.effort = "";
        r.program = claude ? "" : b.path("program").asText(s.aiCodexProgram).trim();
        if (!r.program.isEmpty() && !CodexProvider.PROGRAMS.contains(r.program)) throw new IllegalArgumentException("program must be one of " + CodexProvider.PROGRAMS);
        if (m != null && !m.programs().isEmpty() && !r.program.equals("standard") && !m.programs().contains(r.program)) {
            // known in advance from the account's model list, so do not even try
            String usable = m.programs().contains("standard") ? "" : m.programs().get(0);
            if (!r.program.isEmpty()) {
                r.lang = b.path("lang").asText("en").equals("ko") ? "ko" : "en";
                switchTo(r, new AiProvider.Choice(r.model, usable), null);
            }
            r.program = usable;
        }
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
        r.mode = b.path("mode").asText("test");
        if (!List.of("test", "audit", "advise").contains(r.mode)) throw new IllegalArgumentException("mode must be test, audit or advise");
        r.verify = b.path("verify").asBoolean(true);
        r.allowSource = b.path("allowSource").asBoolean(false) && core.code.folder() != null;
        r.auto = auto;
        r.rules = s.programRules;
        r.targets = tools.targets(r).size();
        if (r.mode.equals("audit")) {
            r.guide = guide(s.aiGuidePath);
            for (int i = 0; i < 100 && core.code.busy(); i++) pause(100);
            List<CodeUnits.Unit> l = tools.units.pending(r, b.path("again").asBoolean(false));
            if (l.isEmpty()) throw new IllegalArgumentException(core.code.files(tools.audit.visible(r)).isEmpty() ? "No code of the targets has been captured yet. Browse the site with the browser cache cleared, or choose a source folder in the Code view."
                    : "All captured code has been audited already. Choose \"audit again\" to repeat it.");
            r.units.addAll(l.subList(0, Math.min(l.size(), Math.max(1, Math.min(2000, b.path("maxUnits").asInt(60))))));
            r.unitsTotal = r.units.size();
        } else if (r.targets == 0) {
            throw new IllegalArgumentException(r.endpointIds != null ? "None of the selected endpoints exists any more"
                    : "Nothing in the target scope has been captured. Set a scope in Burp and browse the target, or select endpoints.");
        }
        Path bin = p.locate(configured(p)).orElseThrow(() -> new IllegalStateException(p.name() + " was not found. Install it, or set its path in Settings."));

        if (!auto) remember(r);
        synchronized (runs) {
            runs.put(r.id, r);
            // runs the operator started stay longest
            for (boolean own : new boolean[]{false, true}) {
                var it = runs.values().iterator();
                while (runs.size() > MAX_RUNS && it.hasNext()) {
                    AiRun x = it.next();
                    if (x.finished() && (own || x.auto)) it.remove();
                }
            }
        }
        pool.submit(() -> run(r, p, bin));
        return r;
    }

    /** Keeps the choices as defaults for the next run. */
    private void remember(AiRun r) {
        boolean claude = r.provider.equals("claude");
        ObjectNode o = Json.obj().put("aiProvider", r.provider).put("aiMaxRequests", r.maxRequests).put("aiMaxMinutes", r.maxMinutes).put("aiRedact", r.redact);
        o.put(claude ? "aiClaudeModel" : "aiCodexModel", r.model).put(claude ? "aiClaudeEffort" : "aiCodexEffort", r.effort);
        if (!claude) o.put("aiCodexProgram", r.program);
        core.settings.update(o);
    }

    private void run(AiRun r, AiProvider p, Path bin) {
        if (r.cancelled) return;
        Path dir = null;
        r.startedAt = System.currentTimeMillis();
        r.status = "running";
        try {
            dir = Files.createTempDirectory("omniburp-ai-");
            List<AiProvider.Choice> rest = new ArrayList<>(p.fallbacks(new AiProvider.Choice(r.model, r.program)));
            String denied, status;
            while (true) {
                int before = r.unitsDone.get();
                String[] outcome = new String[1];
                r.sessionUnits = 0;
                denied = attempt(r, p, bin, dir, outcome);
                status = outcome[0];
                UnitTools.requeue(r);
                if (denied == null) {
                    // a long audit goes on with a fresh context, as long as it makes progress
                    if (status.equals("done") && !r.units.isEmpty() && r.unitsDone.get() > before && !"time".equals(r.limitReached) && !r.cancelled) continue;
                    if (status.equals("done") && !r.units.isEmpty() && !"time".equals(r.limitReached)) {
                        r.event("info", r.lang.equals("ko") ? "모델이 남은 코드 단위 " + r.units.size() + "개를 오딧하지 않고 끝냈습니다. 다시 시작하면 이어집니다." : "The model stopped with " + r.units.size() + " unit(s) not audited; start again to continue.");
                    }
                    break;
                }
                if (rest.isEmpty()) {
                    r.error = Text.truncate(denied, 1000);
                    status = "failed";
                    break;
                }
                switchTo(r, rest.remove(0), denied);
                p.models().stream().filter(m -> m.id().equals(r.model) && !m.efforts().contains(r.effort)).findFirst().ifPresent(m -> r.effort = "");
            }
            if (r.requestedModel != null && status.equals("done") && !r.auto) remember(r);   // start with what works next time
            r.finishedAt = System.currentTimeMillis();
            r.status = status;   // last: pollers read the rest once a run is finished
        } catch (Throwable t) {
            r.error = t.getMessage() == null ? t.toString() : t.getMessage();
            r.status = r.cancelled ? "cancelled" : "failed";
        } finally {
            tools.stopJobs(r);
            r.finishedAt = System.currentTimeMillis();
            r.process = null;
            if (dir != null) ToolRunner.deleteTree(dir);
        }
    }

    /** Continues with something the account can use, and says so on the timeline. */
    private static void switchTo(AiRun r, AiProvider.Choice next, String reason) {
        if (r.requestedModel == null) {
            r.requestedModel = r.model;
            r.requestedProgram = r.program;
        }
        String from = label(r.model, r.program), to = label(next.model(), next.program()), why = reason == null ? "" : " (" + Text.truncate(reason, 300) + ")";
        r.event("info", r.lang.equals("ko") ? "이 계정에서 쓸 수 없는 모델 설정입니다: " + from + ". " + to + " 모델로 계속합니다." + why
                : "This account cannot use " + from + "; continuing with " + to + "." + why);
        r.model = next.model();
        r.program = next.program();
    }

    private static String label(String model, String program) {
        return program.isEmpty() ? model : model + " (" + program + ")";
    }

    /** Runs the CLI once and sets the outcome; returns the provider's message instead when the account cannot use the model. */
    private String attempt(AiRun r, AiProvider p, Path bin, Path dir, String[] outcome) throws Exception {
        List<String> cmd = p.command(bin, new AiProvider.Launch(r.model, r.effort, r.program, mcp.url(), dir));
        r.command = Procs.display(cmd);
        String[] failure = new String[1];
        ObjectNode[] usage = new ObjectNode[1];
        AtomicReference<String> denied = new AtomicReference<>();
        StringBuilder stderr = new StringBuilder();
        AiProvider.Sink sink = new AiProvider.Sink() {
            /** Access problems show up as errors, as notices and as endless retries; the first one settles it. */
            private boolean access(String s) {
                if (r.toolCalls.get() > 0 || !p.accessDenied(s)) return false;
                denied.compareAndSet(null, s);
                return true;
            }

            @Override
            public void text(String s) {
                if (!s.isBlank() && denied.get() == null) r.event("text", s);
            }

            @Override
            public void result(String s) {
                if (!s.isBlank()) r.summary = s;
            }

            @Override
            public void info(String s) {
                if (!s.isBlank() && !access(s)) r.event("info", s);
            }

            @Override
            public void error(String s) {
                if (!access(s)) failure[0] = s;
            }

            @Override
            public void usage(ObjectNode u) {
                usage[0] = u;
            }
        };
        Process proc = Procs.converse(cmd, dir, env -> {
            p.environment(env);
            env.put(AiProvider.TOKEN_ENV, r.token);
        }, AiPrompt.build(r, tools.targets(r), core), line -> {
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
            if (denied.get() != null) break;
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
        if (r.cancelled || denied.get() != null) Procs.kill(proc);
        proc.waitFor(5, TimeUnit.SECONDS);
        Thread.sleep(150);   // let the output readers finish
        String err;
        synchronized (stderr) {
            err = stderr.toString().trim();
        }
        if (denied.get() == null) r.addUsage(usage[0]);
        if (r.cancelled) {
            outcome[0] = "time".equals(r.limitReached) ? "done" : "cancelled";
        } else if (denied.get() != null) {
            return denied.get();
        } else if (failure[0] != null || proc.exitValue() != 0) {
            if (failure[0] == null && r.toolCalls.get() == 0 && p.accessDenied(err)) return err;
            r.error = explain(p, bin, failure[0] != null ? failure[0] : "exit code " + proc.exitValue() + (err.isEmpty() ? "" : ": " + err));
            outcome[0] = "failed";
        } else {
            if (r.toolCalls.get() == 0) r.event("info", "The model finished without using any tool, so nothing was tested.");
            outcome[0] = "done";
        }
        return null;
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
        String hint = p.safeguardHint(msg);
        return hint != null ? hint + " (" + Text.truncate(msg, 600) + ")" : Text.truncate(msg, 3000);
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

    /** Recommendations of all runs, newest first; for one endpoint or for all of them. */
    public List<Suggestion> suggestions(String endpointId) {
        List<Suggestion> out = new ArrayList<>();
        synchronized (runs) {
            for (AiRun r : runs.values()) for (Suggestion s : r.suggestionsCopy()) if (Text.blank(endpointId) || s.endpointId.equals(endpointId)) out.add(s);
        }
        out.sort(java.util.Comparator.comparingInt((Suggestion s) -> List.of("high", "medium", "low").indexOf(s.priority)).thenComparing(s -> -s.ts));
        return out;
    }

    public AiWatcher watcher() {
        return watcher;
    }

    /** Units a new audit of the captured code would go through. */
    int pendingUnits() {
        return tools.units.pending(new AiRun(), false).size();
    }

    /** The latest automatic run. */
    AiRun lastAuto() {
        synchronized (runs) {
            AiRun last = null;
            for (AiRun r : runs.values()) if (r.auto) last = r;
            return last;
        }
    }

    boolean busy() {
        synchronized (runs) {
            return runs.values().stream().anyMatch(r -> r.auto && !r.finished());
        }
    }

    public void clearFinished() {
        synchronized (runs) {
            runs.values().removeIf(AiRun::finished);
        }
    }

    public void shutdown() {
        watcher.stop();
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
