package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.OmniBurpCore;
import com.omniburp.code.AuditStore;
import com.omniburp.code.CodeScope;
import com.omniburp.code.CodeUnits;
import com.omniburp.project.ResultStore;
import com.omniburp.scan.checks.ToolRunner;
import com.omniburp.settings.AppSettings;
import com.omniburp.tools.Procs;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Starts AI runs: launches the chosen CLI against OmniBurp's MCP server, watches its limits and collects its results. */
public final class AiOrchestrator {
    private final OmniBurpCore core;
    private final AiTools tools;
    private final McpServer mcp;
    private final Map<String, AiProvider> providers = new LinkedHashMap<>();
    /** The runs of the open project. */
    public final ResultStore<AiRun> store;
    private volatile AiRun lastAuto;
    private final ExecutorService pool = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "omniburp-ai");
        t.setDaemon(true);
        return t;
    });
    /** Shortened by tests. */
    long minuteMs = 60_000;
    /** The same for pauses. */
    long pauseMs = 60_000;
    private ArrayNode described;
    private String describedFor;
    private final AiWatcher watcher;

    /** A paused run and when it goes on. */
    private record Wait(long at, boolean auto) {}

    /** By run id; only for as long as the program runs and the project is open. */
    private final Map<String, Wait> waiting = new ConcurrentHashMap<>();
    private ScheduledExecutorService clock;

    public AiOrchestrator(OmniBurpCore core) {
        this.core = core;
        this.tools = new AiTools(core);
        this.store = new ResultStore<>("ai", AiRun.kind(tools::used), core::log);
        this.mcp = new McpServer(tools, store::live);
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

    /** Reads provider, model, effort and program of a request into a run. */
    private void choose(AiRun r, AiProvider p, JsonNode b) {
        AppSettings.Data s = core.settings.get();
        boolean claude = p.id().equals("claude");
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
            if (!r.program.isEmpty()) switchTo(r, new AiProvider.Choice(r.model, usable), null);
            r.program = usable;
        }
    }

    AiRun submit(JsonNode b, boolean auto) {
        AppSettings.Data s = core.settings.get();
        AiProvider p = providers.get(b.path("provider").asText(s.aiProvider));
        if (p == null) throw new IllegalArgumentException("provider must be claude or codex");
        if (!b.path("authorized").asBoolean(false)) throw new IllegalArgumentException("Confirm that you are authorized to test the selected targets");
        AiRun r = new AiRun();
        r.lang = b.path("lang").asText("en").equals("ko") ? "ko" : "en";
        choose(r, p, b);
        r.goal = Text.truncate(b.path("goal").asText("").trim(), 8000);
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
        r.autoResume = b.path("autoResume").asBoolean(true);
        r.rules = s.programRules;
        r.targets = tools.targets(r).size();
        if (r.mode.equals("audit")) {
            r.guide = guide(s.aiGuidePath);
            for (int i = 0; i < 100 && core.code.busy(); i++) pause(100);
            r.again = b.path("again").asBoolean(false);
            CodeScope scope = CodeScope.of(b.path("scope"));
            List<CodeUnits.Unit> l = tools.units.pending(r, scope, r.again);
            if (scope != null) {
                if (l.isEmpty()) throw new IllegalArgumentException(tools.units.pending(r, scope, true).isEmpty() ? "No captured code belongs to the selection, or it lies outside the target scope."
                        : "The selected code has been audited already. Choose \"audit again\" to repeat it.");
                List<String> names = scope.names(core.code, core.repo);
                r.scope = Json.obj().put("kind", scope.endpointIds().isEmpty() ? "code" : "api").put("count", names.size());
                r.scope.set("names", Json.valueToTree(names.subList(0, Math.min(30, names.size()))));
            }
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
        store.add(r);
        if (auto) lastAuto = r;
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

    /** Ends a stretch of work. The status comes last: pollers read the rest once a run is finished. */
    private static void end(AiRun r, String status) {
        r.finishedAt = System.currentTimeMillis();
        long ms = r.resumedAt == 0 ? 0 : r.finishedAt - r.resumedAt;
        r.resumedAt = 0;
        r.activeMs += ms;
        r.spentMs += ms;
        r.status = status;
    }

    private void run(AiRun r, AiProvider p, Path bin) {
        if (r.cancelled) {
            r.status = "cancelled";
            store.finish(r);
            return;
        }
        Path dir = null;
        r.resumedAt = System.currentTimeMillis();
        if (r.startedAt == 0) r.startedAt = r.resumedAt;
        r.status = "running";
        int units = r.unitsDone.get(), calls = r.toolCalls.get();
        try {
            dir = Files.createTempDirectory("omniburp-ai-");
            List<AiProvider.Choice> rest = new ArrayList<>(p.fallbacks(new AiProvider.Choice(r.model, r.program)));
            String denied, status;
            while (true) {
                int before = r.unitsDone.get();
                String[] outcome = new String[1];
                UsageLimit[] limit = new UsageLimit[1];
                r.sessionUnits = 0;
                denied = attempt(r, p, bin, dir, outcome, limit);
                status = outcome[0];
                UnitTools.requeue(r);
                if (limit[0] != null) {
                    if (r.mode.equals("audit") && r.units.isEmpty() && (!r.sends() || unproven(r).isEmpty())) {
                        status = "done";   // the limit came after the work
                        break;
                    }
                    status = "paused";
                    hold(r, limit[0], r.mode.equals("audit") && !r.units.isEmpty() ? r.unitsDone.get() > units : r.toolCalls.get() > calls);
                    break;
                }
                if (denied == null) {
                    r.resumed = false;
                    // a long audit goes on with a fresh context, as long as it makes progress
                    if (status.equals("done") && !r.units.isEmpty() && r.unitsDone.get() > before && !"time".equals(r.limitReached) && !r.cancelled) continue;
                    if (status.equals("done") && !r.units.isEmpty() && !"time".equals(r.limitReached)) {
                        r.event("info", r.lang.equals("ko") ? "모델이 남은 코드 단위 " + r.units.size() + "개를 오딧하지 않고 끝냈습니다. 이어하기를 누르면 계속합니다." : "The model stopped with " + r.units.size() + " unit(s) not audited; press Continue to go on.");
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
            end(r, status);
        } catch (Throwable t) {
            UnitTools.requeue(r);
            r.error = t.getMessage() == null ? t.toString() : t.getMessage();
            end(r, r.cancelled ? "cancelled" : "failed");
        } finally {
            tools.stopJobs(r);
            r.process = null;
            if (dir != null) ToolRunner.deleteTree(dir);
            store.finish(r);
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

    // ------------------------------------------------------------------ pausing and continuing

    private static String clockTime(long at) {
        return new java.text.SimpleDateFormat("MM-dd HH:mm").format(new java.util.Date(at));
    }

    /** The provider will not go on for now: decides when to try again. {@code progress}: something was done since the last pause. */
    private void hold(AiRun r, UsageLimit l, boolean progress) {
        r.pausedBy = l.kind();
        r.pauseNote = l.message();
        r.resetsAt = l.resetsAt();
        r.fruitless = progress ? 0 : r.fruitless + 1;
        long now = System.currentTimeMillis(), at = 0;
        if (l.kind().equals("busy")) {
            if (r.fruitless <= 8) at = Math.max(now, l.resetsAt()) + pauseMs * Math.min(30, 1L << Math.min(5, r.fruitless));
        } else if (l.resetsAt() > 0) {
            if (r.fruitless <= 5) at = Math.max(now, l.resetsAt()) + pauseMs;
        } else if (l.kind().equals("usage") && r.fruitless <= 20) {
            at = now + 30 * pauseMs;   // the provider does not say when, so ask from time to time; asking costs nothing
        }
        if (!r.autoResume || r.cancelled) at = 0;
        boolean ko = r.lang.equals("ko");
        String next = at > 0 ? (ko ? "%s에 이어서 진행합니다." : "It goes on at %s.").formatted(clockTime(at)) : ko ? "이어하기를 누르면 계속합니다." : "Press Continue to go on.";
        r.event("info", (ko ? l.kind().equals("busy") ? "AI 서버가 혼잡해 잠시 멈췄습니다." : "AI 사용량 한도에 도달해 멈췄습니다. 지금까지의 결과는 저장되어 있습니다."
                : l.kind().equals("busy") ? "Paused because the AI provider is overloaded." : "Paused at the usage limit of the AI account. Results so far are saved.") + " " + next + " (" + l.message() + ")");
        if (at == 0) return;
        waiting.put(r.id, new Wait(at, r.auto));
        synchronized (waiting) {
            if (clock != null) return;
            clock = Executors.newSingleThreadScheduledExecutor(x -> {
                Thread t = new Thread(x, "omniburp-ai-clock");
                t.setDaemon(true);
                return t;
            });
            // looks at the time of day, because a computer that sleeps meanwhile would stretch a timer
            long tick = Math.max(20, Math.min(5000, pauseMs / 12));
            clock.scheduleWithFixedDelay(this::wake, tick, tick, TimeUnit.MILLISECONDS);
        }
    }

    private void wake() {
        long now = System.currentTimeMillis();
        for (var e : List.copyOf(waiting.entrySet())) {
            if (e.getValue().at > now || !waiting.remove(e.getKey(), e.getValue())) continue;
            try {
                resume(e.getKey(), Json.obj(), true);
            } catch (RuntimeException x) {
                core.log("AI run " + e.getKey() + " could not be continued: " + x.getMessage());
                AiRun r = store.reopen(e.getKey());
                if (r == null) continue;
                r.event("error", x.getMessage());
                store.finish(r);
            }
        }
    }

    /** Issues this run saved but has not tried to prove. */
    private List<AuditStore.Issue> unproven(AiRun r) {
        return List.copyOf(r.issueIds).stream().map(core.audits::issue).filter(i -> i != null && i.status.equals("open") && i.note.isEmpty()).toList();
    }

    /** Continues a run where it stopped, if wanted with another provider or model, and with its limits granted anew. */
    public AiRun resume(String id, JsonNode b) {
        return resume(id, b, false);
    }

    private AiRun resume(String id, JsonNode b, boolean auto) {
        synchronized (waiting) {
            for (int i = 0; i < 100 && store.live().stream().anyMatch(x -> x.id.equals(id) && x.finished()); i++) pause(20);   // about to be saved
            AiRun r = store.settled(id) ? store.get(id) : null;
            if (r == null) throw new IllegalArgumentException("There is no such run, or it is still running");
            if (!r.view(Integer.MAX_VALUE).path("resumable").asBoolean()) throw new IllegalArgumentException("This run is complete; start a new one");
            AppSettings.Data s = core.settings.get();
            AiProvider p = providers.get(b.path("provider").asText(r.provider));
            if (p == null) throw new IllegalArgumentException("provider must be claude or codex");
            AiRun x = new AiRun();   // checks everything before the run is touched
            x.lang = r.lang;
            choose(x, p, b.hasNonNull("model") ? b : Json.obj().put("model", r.model).put("effort", r.effort).put("program", r.program));
            boolean audit = r.mode.equals("audit");
            String guide = audit ? guide(s.aiGuidePath) : "";
            for (int i = 0; audit && i < 100 && core.code.busy(); i++) pause(100);
            List<CodeUnits.Unit> units = audit ? tools.units.left(r) : List.of();
            int before = r.unitsLeft().size(), targets = tools.targets(r).size();
            if (audit && units.isEmpty() && (!r.sends() || unproven(r).isEmpty())) {
                if (tools.units.overtaken(r) && store.reopen(id) == r) {
                    waiting.remove(id);
                    synchronized (r.units) {
                        r.unitsOut.clear();
                        r.units.clear();
                        r.left = List.of();
                    }
                    r.unitsTotal = r.unitsDone.get();
                    r.pausedBy = r.pauseNote = r.limitReached = r.error = null;
                    r.resetsAt = 0;
                    r.event("info", r.lang.equals("ko") ? "남아 있던 코드 단위 " + before + "개는 다른 실행에서 이미 오딧했으므로 여기서 마칩니다." : "The " + before + " unit(s) that were left have been audited by another run, so this one is complete.");
                    r.status = "done";
                    store.finish(r);
                    return r;
                }
                throw new IllegalArgumentException("Nothing is left to do: the remaining code was audited by another run, or it is no longer captured");
            }
            if (!audit && targets == 0) throw new IllegalArgumentException("None of the targets of this run is in scope any more");
            Path bin = p.locate(configured(p)).orElseThrow(() -> new IllegalStateException(p.name() + " was not found. Install it, or set its path in Settings."));
            if (store.reopen(id) != r) throw new IllegalStateException("The run could not be opened");

            waiting.remove(id);
            r.provider = x.provider;
            r.providerName = x.providerName;
            if (b.hasNonNull("model") || x.requestedModel != null) {
                r.requestedModel = x.requestedModel;
                r.requestedProgram = x.requestedProgram;
            }
            r.model = x.model;
            r.effort = x.effort;
            r.program = x.program;
            if (b.has("autoResume")) r.autoResume = b.path("autoResume").asBoolean();
            if (!auto) {
                r.requestsBefore = tools.used(r);
                r.spentMs = 0;
                r.fruitless = 0;
            }
            r.pausedBy = r.pauseNote = r.limitReached = r.error = null;
            r.resetsAt = r.finishedAt = 0;
            r.cancelled = false;
            r.resumed = true;
            r.rules = s.programRules;
            r.guide = guide;
            r.targets = targets;
            if (r.redactor == null) r.redactor = new Redactor(r.redact);
            if (audit) {
                synchronized (r.units) {
                    r.unitsOut.clear();
                    r.units.clear();
                    r.units.addAll(units);
                    r.left = List.of();
                }
                r.unitsTotal = r.unitsDone.get() + units.size();
            }
            boolean ko = r.lang.equals("ko");
            r.event("info", (ko ? "이어서 진행합니다" : "Continuing") + " · " + label(r.providerName + " " + r.model, r.program)
                    + (!audit ? "" : (ko ? " · 남은 코드 단위 " + units.size() + "개" : " · " + units.size() + " unit(s) left")
                    + (before > units.size() ? ko ? " (" + (before - units.size()) + "개는 다른 실행에서 이미 오딧했거나 코드가 바뀌어 제외)" : " (" + (before - units.size()) + " left out: audited by another run, or changed)" : "")));
            r.status = "queued";
            if (r.auto) lastAuto = r;
            pool.submit(() -> run(r, p, bin));
            return r;
        }
    }

    /** What an audit limited to {@code b.scope} would cover. */
    public ObjectNode preview(JsonNode b) {
        AiRun r = new AiRun();
        r.allowSource = b.path("allowSource").asBoolean(false) && core.code.folder() != null;
        CodeScope scope = CodeScope.of(b.path("scope"));
        if (scope == null) throw new IllegalArgumentException("Select endpoints, files or units");
        return tools.units.preview(r, scope);
    }

    /** Runs of the watcher do not go on by themselves any more. */
    void forgetAuto() {
        waiting.values().removeIf(w -> w.auto);
    }

    /** When the watcher's paused run goes on, 0 if none waits. */
    long autoWait() {
        return waiting.values().stream().filter(w -> w.auto).mapToLong(w -> w.at).max().orElse(0);
    }

    /** Adds what only this session knows: when a paused run goes on. */
    private ObjectNode timed(ObjectNode summary, String id) {
        Wait w = waiting.get(id);
        return w == null ? summary : summary.deepCopy().put("resumeAt", w.at);
    }

    // ------------------------------------------------------------------ one session

    /**
     * Runs the CLI once and sets the outcome, or the limit that ended it; returns the provider's message instead when the account
     * cannot use the model.
     */
    private String attempt(AiRun r, AiProvider p, Path bin, Path dir, String[] outcome, UsageLimit[] limit) throws Exception {
        List<String> cmd = p.command(bin, new AiProvider.Launch(r.model, r.effort, r.program, mcp.url(), dir));
        r.command = Procs.display(cmd);
        String[] failure = new String[1];
        int calls = r.toolCalls.get();
        long[] used = {-1, 0, 0};   // allowance used up: when it comes back (0 unknown, -1 not used up), when the CLI said so, and the tool calls by then
        ObjectNode[] usage = new ObjectNode[1];
        AtomicReference<String> denied = new AtomicReference<>();
        StringBuilder stderr = new StringBuilder();
        AiProvider.Sink sink = new AiProvider.Sink() {
            /** Access problems show up as errors, as notices and as endless retries; the first one settles it. */
            private boolean access(String s) {
                if (r.toolCalls.get() > calls || !p.accessDenied(s) || UsageLimit.of(s) != null) return false;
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

            @Override
            public void allowance(boolean usedUp, long resetsAt) {
                used[0] = usedUp ? resetsAt : -1;
                used[1] = System.currentTimeMillis();
                used[2] = r.toolCalls.get();
            }
        };
        Process proc = Procs.converse(cmd, dir, env -> {
            p.environment(env);
            env.put(AiProvider.TOKEN_ENV, r.token);
        }, AiPrompt.build(r, tools.targets(r), core, Math.max(0, r.requestsBefore + r.maxRequests - tools.used(r)), r.resumed ? unproven(r) : List.of()), line -> {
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
        long deadline = r.resumedAt + r.maxMinutes * minuteMs - r.spentMs;
        boolean stuck = false;
        while (!proc.waitFor(300, TimeUnit.MILLISECONDS)) {
            if (denied.get() != null) break;
            if (r.limitReached == null && System.currentTimeMillis() > deadline) {
                r.limitReached = "time";
                r.cancelled = true;
            }
            // a CLI that waits for its allowance instead of ending would only use up the run's time
            if (used[0] >= 0 && r.toolCalls.get() > used[2]) used[0] = -1;
            if (used[0] >= 0 && System.currentTimeMillis() - used[1] > 2 * pauseMs) stuck = true;
            if (r.limitReached == null && tools.used(r) >= r.requestsBefore + r.maxRequests) {
                // checked here because a scan's size is not known in advance; the model may still report, only the traffic stops
                r.limitReached = "requests";
                tools.stopJobs(r);
            }
            if (r.cancelled || stuck) break;
        }
        if (r.cancelled || stuck || denied.get() != null) Procs.kill(proc);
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
        } else if (failure[0] != null || stuck || proc.exitValue() != 0) {
            String said = failure[0] != null ? failure[0] : err;
            UsageLimit l = UsageLimit.of(said);
            if (used[0] >= 0) l = l == null ? new UsageLimit("usage", Text.truncate(said.isEmpty() ? p.name() + ": usage limit reached" : said, 600), used[0]) : used[0] > 0 ? l.until(used[0]) : l;
            if (l != null) {
                limit[0] = l;
                return null;
            }
            if (failure[0] == null && r.toolCalls.get() == calls && p.accessDenied(err)) return err;
            r.error = explain(p, bin, failure[0] != null ? failure[0] : "exit code " + proc.exitValue() + (err.isEmpty() ? "" : ": " + err));
            outcome[0] = "failed";
        } else {
            if (r.toolCalls.get() == calls) r.event("info", "The model finished without using any tool, so nothing was tested.");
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
        return store.get(id);
    }

    /** A run with the timeline events that changed after {@code since}. */
    public ObjectNode view(AiRun r, int since) {
        return timed(r.view(since).put("requests", tools.used(r)), r.id);
    }

    /** All runs, newest first. */
    public List<AiRun> list() {
        return store.list();
    }

    /** Newest first, without their timelines; {@code limit} 0 returns all. */
    public ArrayNode summaries(int limit) {
        ArrayNode a = Json.arr();
        for (ObjectNode s : store.summaries(limit)) a.add(timed(s, s.path("id").asText()));
        return a;
    }

    /** Stops a run; one that waits for a limit stays paused and does not go on by itself. */
    public boolean cancel(String id) {
        if (waiting.remove(id) != null) return true;
        for (AiRun r : store.live()) {
            if (!r.id.equals(id)) continue;
            r.cancelled = true;
            if (r.status.equals("queued")) r.status = "cancelled";
            tools.stopJobs(r);
            return true;
        }
        return false;
    }

    /** Recommendations of all runs, newest first; for one endpoint or for all of them. */
    public List<Suggestion> suggestions(String endpointId) {
        List<Suggestion> out = new ArrayList<>();
        for (ObjectNode r : store.summaries(0)) {
            for (JsonNode s : r.path("suggestions")) if (Text.blank(endpointId) || s.path("endpointId").asText().equals(endpointId)) out.add(Json.convert(s, Suggestion.class));
        }
        out.sort(java.util.Comparator.comparingInt((Suggestion s) -> List.of("high", "medium", "low").indexOf(s.priority)).thenComparing(s -> -s.ts));
        return out;
    }

    public AiWatcher watcher() {
        return watcher;
    }

    /** Units a new audit of the captured code would go through. */
    int pendingUnits() {
        return tools.units.pending(new AiRun(), null, false).size();
    }

    /** The latest automatic run since the project was opened. */
    AiRun lastAuto() {
        return lastAuto;
    }

    boolean busy() {
        return autoWait() > 0 || store.live().stream().anyMatch(r -> r.auto);
    }

    /** Shows the runs of another project. */
    public void open(com.omniburp.project.Folder f) {
        watcher.stop();
        waiting.clear();
        lastAuto = null;
        store.open(f);
    }

    public void shutdown() {
        watcher.stop();
        waiting.clear();
        synchronized (waiting) {
            if (clock != null) clock.shutdownNow();
        }
        for (AiRun r : store.live()) {
            r.cancelled = true;
            Procs.kill(r.process);
        }
        pool.shutdownNow();
        mcp.stop();
        ResultStore.await(pool);
        store.close();
    }
}
