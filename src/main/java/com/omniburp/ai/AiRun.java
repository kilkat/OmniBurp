package com.omniburp.ai;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.net.RawResponse;
import com.omniburp.project.ResultStore;
import com.omniburp.scan.Finding;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** One AI-driven test: its limits, what the model did, and what it reported. */
public class AiRun {
    private static final int MAX_EVENTS = 2000;

    public String id = "ai-" + Text.randomToken(4);
    public String provider;
    public String providerName;
    public String model;
    /** What the user asked for, when the account could not use it and the run continued with something else. */
    public String requestedModel;
    public String requestedProgram;
    public String effort = "";
    public String program = "";
    public String goal = "";
    /** test: find and prove vulnerabilities; audit: the same, starting from the code; advise: recommend tests, send nothing. */
    public String mode = "test";
    /** Audits only: whether the model may prove what it read with requests. */
    public boolean verify = true;
    /** Audits only: what the operator limited the audit to, {kind: api or code, names, count}; null means all captured code. */
    public ObjectNode scope;
    /** Audits only: units to go through in this run. */
    public int unitsTotal;
    /** Started by the watcher instead of the operator. */
    public boolean auto;
    /** Whether the operator's local source folder may be read. */
    public boolean allowSource;
    public String lang = "en";
    /** queued, running, done, failed, cancelled, or paused: the provider's limit was reached and the run can go on later. */
    public String status = "queued";
    /** Paused only: "usage", "credits" or "busy", see {@link UsageLimit}; what the provider said; and when the limit ends, 0 if unknown. */
    public String pausedBy;
    public String pauseNote;
    public long resetsAt;
    /** Whether a paused run goes on by itself when the limit is over. */
    public boolean autoResume = true;
    /** Pauses in a row without any progress between them. */
    public int fruitless;
    /** Why the run ended early: "time" or "requests". */
    public String limitReached;
    public String error;
    public long createdAt = System.currentTimeMillis();
    public long startedAt;
    public long finishedAt;
    /** Start of the current stretch of work, 0 while there is none. */
    public long resumedAt;
    /** Time worked in finished stretches; waiting for a limit does not count. */
    public long activeMs;
    /** The part of it that counts towards {@link #maxMinutes}: the operator continuing a run grants its limits anew. */
    public long spentMs;
    public int maxRequests;
    public int maxMinutes;
    /** Requests from before the limits were granted anew. */
    public int requestsBefore;
    /** Audits only: units that already had a result were included. */
    public boolean again;
    public boolean allowDestructive;
    public boolean allowExternal;
    public boolean redact;
    /** Endpoints picked by the user; null means everything inside the target scope. */
    public Set<String> endpointIds;
    public int targets;
    public String summary = "";
    public String command;
    public ObjectNode usage;
    /** The operator's audit instructions and the program's rules, for the prompt. */
    @JsonIgnore
    transient String guide = "";
    @JsonIgnore
    transient String rules = "";

    @JsonIgnore
    final transient String token = Text.randomToken(24);
    @JsonIgnore
    transient Redactor redactor;
    @JsonIgnore
    transient volatile boolean cancelled;
    @JsonIgnore
    transient volatile Process process;
    @JsonIgnore
    final transient AtomicInteger direct = new AtomicInteger();
    @JsonIgnore
    final transient AtomicInteger toolCalls = new AtomicInteger();
    @JsonIgnore
    final transient Set<String> jobs = Collections.synchronizedSet(new LinkedHashSet<>());
    @JsonIgnore
    final transient Map<String, Sent> exchanges = Collections.synchronizedMap(new LinkedHashMap<>());
    @JsonIgnore
    private final transient List<Event> events = new ArrayList<>();
    @JsonIgnore
    private final transient List<Finding> findings = new ArrayList<>();
    @JsonIgnore
    private final transient List<Suggestion> suggestions = new ArrayList<>();
    /** Callback hosts handed out, with the model's note. */
    @JsonIgnore
    final transient Map<String, String> callbacks = Collections.synchronizedMap(new LinkedHashMap<>());
    @JsonIgnore
    private transient JsonNode plan = Json.arr();
    @JsonIgnore
    private transient int seq;

    record Sent(String endpointId, String request, RawResponse response) {}

    /** A line of the timeline: "text", "tool", "info" or "error". Tool events are updated when the call returns. */
    public static class Event {
        /** Stays the same when the event is updated; {@code seq} moves on. */
        public int n;
        public int seq;
        public long ts = System.currentTimeMillis();
        public String type;
        public String text;
        public String tool;
        public JsonNode args;
        public String status;
        public Long ms;
        public String job;
    }

    /** Nothing is being done for it at the moment. */
    public boolean finished() {
        return !status.equals("queued") && !status.equals("running");
    }

    static String key(com.omniburp.code.CodeUnits.Unit u) {
        return Text.nz(u.origin()) + "\n" + u.id();
    }

    /** Keys of the units an audit has not finished, those the model was working on first. */
    List<String> unitsLeft() {
        synchronized (units) {
            if (units.isEmpty() && unitsOut.isEmpty()) return left;
            List<String> l = new ArrayList<>();
            for (var u : List.copyOf(unitsOut.values())) l.add(key(u));
            for (var u : units) l.add(key(u));
            return l;
        }
    }

    private boolean resumable(int unitsLeft) {
        return switch (status) {
            case "paused" -> true;
            case "failed", "cancelled" -> !mode.equals("audit") || unitsLeft > 0;
            case "done" -> mode.equals("audit") ? unitsLeft > 0 : limitReached != null;
            default -> false;
        };
    }

    /** Units still to be handed out; also the lock for the unit fields. */
    @JsonIgnore
    final transient java.util.ArrayDeque<com.omniburp.code.CodeUnits.Unit> units = new java.util.ArrayDeque<>();
    /** The same for a run that was read from disk, see {@link #key}. */
    @JsonIgnore
    transient List<String> left = List.of();
    /** Set while the first session after an interruption has not started: it is told what was done before. */
    @JsonIgnore
    transient volatile boolean resumed;
    /** Units the model has but has not submitted. */
    @JsonIgnore
    final transient Map<String, com.omniburp.code.CodeUnits.Unit> unitsOut = Collections.synchronizedMap(new LinkedHashMap<>());
    @JsonIgnore
    final transient AtomicInteger unitsDone = new AtomicInteger();
    @JsonIgnore
    transient int unitsGone;
    /** A session is one start of the CLI; a long audit uses several, so that each begins with an empty context. */
    @JsonIgnore
    transient int sessionUnits;
    @JsonIgnore
    transient int sessionLimit = 14;
    /** Saved issues this run found. */
    @JsonIgnore
    final transient Set<String> issueIds = Collections.synchronizedSet(new LinkedHashSet<>());

    /** Whether this kind of run may send requests to the targets. */
    boolean sends() {
        return mode.equals("audit") ? verify : !mode.equals("advise");
    }

    /** Sums up the sessions of a run. */
    synchronized void addUsage(ObjectNode u) {
        if (u == null) return;
        if (usage == null) {
            usage = u;
            return;
        }
        ObjectNode sum = usage.deepCopy();
        u.fields().forEachRemaining(f -> {
            if (!f.getValue().isNumber()) sum.set(f.getKey(), f.getValue());
            else if (f.getValue().isIntegralNumber()) sum.put(f.getKey(), sum.path(f.getKey()).asLong() + f.getValue().asLong());
            else sum.put(f.getKey(), sum.path(f.getKey()).asDouble() + f.getValue().asDouble());
        });
        usage = sum;
    }

    /** Adds a recommendation, or replaces an earlier version of it. */
    synchronized void suggest(Suggestion s) {
        for (int i = 0; i < suggestions.size(); i++) {
            Suggestion x = suggestions.get(i);
            if (x.endpointId.equals(s.endpointId) && x.title.equalsIgnoreCase(s.title)) {
                s.id = x.id;
                suggestions.set(i, s);
                return;
            }
        }
        if (suggestions.size() >= 300) throw new IllegalStateException("At most 300 recommendations per run");
        s.id = id + "-s" + (suggestions.size() + 1);
        suggestions.add(s);
    }

    public synchronized List<Suggestion> suggestionsCopy() {
        return new ArrayList<>(suggestions);
    }

    synchronized Event event(String type, String text) {
        Event e = new Event();
        e.type = type;
        e.text = Text.truncate(text, 20_000);
        e.seq = e.n = ++seq;
        events.add(e);
        if (events.size() > MAX_EVENTS) events.remove(0);
        return e;
    }

    /** Marks an event as changed so that pollers receive it again. */
    synchronized void touch(Event e) {
        e.seq = ++seq;
    }

    synchronized void plan(JsonNode steps) {
        plan = steps;
    }

    synchronized JsonNode plan() {
        return plan;
    }

    /** Adds a finding, or replaces an earlier report of the same issue. */
    synchronized Finding report(Finding f) {
        for (int i = 0; i < findings.size(); i++) {
            Finding x = findings.get(i);
            if (x.title.equalsIgnoreCase(f.title) && java.util.Objects.equals(x.endpointId, f.endpointId) && java.util.Objects.equals(x.location, f.location)) {
                f.id = x.id;
                findings.set(i, f);
                return f;
            }
        }
        f.id = "a" + (findings.size() + 1);
        findings.add(f);
        return f;
    }

    public synchronized Finding finding(String fid) {
        for (Finding f : findings) if (f.id.equals(fid)) return f;
        return null;
    }

    public synchronized List<Finding> findingsCopy() {
        return new ArrayList<>(findings);
    }

    public synchronized List<Event> eventsCopy() {
        return new ArrayList<>(events);
    }

    // ------------------------------------------------------------------ saving

    private static void strings(JsonNode l, java.util.function.Consumer<String> to) {
        l.forEach(n -> to.accept(n.asText()));
    }

    private ObjectNode save(int requests) {
        List<String> open = mode.equals("audit") ? unitsLeft() : List.of();
        ObjectNode o = save(requests, view(0));
        if (!open.isEmpty()) o.set("left", Json.valueToTree(open));
        return o;
    }

    private synchronized ObjectNode save(int requests, ObjectNode o) {
        // the view leaves the exchanges out
        o.set("findings", Json.valueToTree(findings));
        o.put("requests", requests).put("unitsDone", unitsDone.get());
        o.set("issueIds", Json.valueToTree(List.copyOf(issueIds)));
        return o;
    }

    private static AiRun load(ObjectNode o) {
        AiRun r = Json.convert(o, AiRun.class);
        r.seq = o.path("seq").asInt();
        r.toolCalls.set(o.path("toolCalls").asInt());
        r.unitsDone.set(o.path("unitsDone").asInt());
        r.direct.set(o.path("requests").asInt());   // those of its jobs included, which may be deleted by now
        strings(o.path("issueIds"), r.issueIds::add);
        List<String> open = new ArrayList<>();
        strings(o.path("left"), open::add);
        r.left = open;
        r.plan = o.path("plan").isArray() ? o.path("plan") : Json.arr();
        for (JsonNode n : o.path("events")) r.events.add(Json.convert(n, Event.class));
        for (JsonNode n : o.path("findings")) r.findings.add(Json.convert(n, Finding.class));
        for (JsonNode n : o.path("suggestions")) r.suggestions.add(Json.convert(n, Suggestion.class));
        return r;
    }

    /** How runs are saved with their project; {@code used} tells how many requests a run has sent. */
    static ResultStore.Kind<AiRun> kind(java.util.function.ToIntFunction<AiRun> used) {
        return new ResultStore.Kind<>() {
            @Override
            public String id(AiRun r) {
                return r.id;
            }

            @Override
            public ObjectNode summary(AiRun r) {
                return r.view(Integer.MAX_VALUE).put("requests", used.applyAsInt(r));
            }

            @Override
            public ObjectNode save(AiRun r) {
                return r.save(used.applyAsInt(r));
            }

            @Override
            public AiRun load(ObjectNode o) {
                return AiRun.load(o);
            }

            @Override
            public void interrupted(AiRun r) {
                if (r.finished()) return;
                r.event("error", ResultStore.INTERRUPTED);
                r.finishedAt = Math.max(r.startedAt, r.finishedAt);
                r.status = "cancelled";
            }
        };
    }

    public ObjectNode view(int since) {
        int open = mode.equals("audit") ? unitsLeft().size() : 0;
        ObjectNode o = describe(since);
        if (open > 0) o.put("unitsLeft", open);
        if (resumable(open)) o.put("resumable", true);
        return o;
    }

    private synchronized ObjectNode describe(int since) {
        ObjectNode o = (ObjectNode) Json.valueToTree(this);
        o.put("seq", seq);
        o.put("toolCalls", toolCalls.get());
        if (mode.equals("audit")) {
            o.put("unitsDone", unitsDone.get());
            o.set("issueIds", Json.valueToTree(List.copyOf(issueIds)));
        }
        o.set("plan", plan);
        ArrayNode ev = o.putArray("events");
        List<Event> l = new ArrayList<>(events);
        l.sort(Comparator.comparingInt(e -> e.n));
        for (Event e : l) if (e.seq > since) ev.add(Json.valueToTree(e));
        ArrayNode fs = o.putArray("findings");
        List<Finding> sorted = new ArrayList<>(findings);
        sorted.sort(Comparator.comparingInt(f -> Finding.rank(f.severity)));
        for (Finding f : sorted) {
            ObjectNode n = (ObjectNode) Json.valueToTree(f);
            n.remove(List.of("request", "response"));
            fs.add(n);
        }
        o.set("suggestions", Json.valueToTree(suggestions));
        return o;
    }
}
