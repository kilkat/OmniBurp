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
    /** Audits only: units to go through in this run. */
    public int unitsTotal;
    /** Started by the watcher instead of the operator. */
    public boolean auto;
    /** Whether the operator's local source folder may be read. */
    public boolean allowSource;
    public String lang = "en";
    public String status = "queued";   // queued, running, done, failed, cancelled
    /** Why the run ended early: "time" or "requests". */
    public String limitReached;
    public String error;
    public long createdAt = System.currentTimeMillis();
    public long startedAt;
    public long finishedAt;
    public int maxRequests;
    public int maxMinutes;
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

    public boolean finished() {
        return status.equals("done") || status.equals("failed") || status.equals("cancelled");
    }

    /** Units still to be handed out; also the lock for the unit fields. */
    @JsonIgnore
    final transient java.util.ArrayDeque<com.omniburp.code.CodeUnits.Unit> units = new java.util.ArrayDeque<>();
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

    private synchronized ObjectNode save(int requests) {
        ObjectNode o = view(0);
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

    public synchronized ObjectNode view(int since) {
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
