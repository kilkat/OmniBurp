package com.omniburp.ai;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.net.RawResponse;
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
    public String effort = "";
    public String program = "";
    public String goal = "";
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

    public synchronized ObjectNode view(int since) {
        ObjectNode o = (ObjectNode) Json.valueToTree(this);
        o.put("seq", seq);
        o.put("toolCalls", toolCalls.get());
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
        return o;
    }
}
