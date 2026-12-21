package com.omniburp.tools;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.util.ArrayList;
import java.util.List;

/** A background job run by an external tool (nuclei, sstimap, installers). */
public class ToolJob {
    public static final int MAX_LOG = 400;
    public static final int MAX_FINDINGS = 20000;

    public String id;
    public String tool;
    public String label;
    public String status = "queued";   // queued, running, done, failed, cancelled
    public String command;
    public String error;
    public long createdAt = System.currentTimeMillis();
    public long startedAt;
    public long finishedAt;
    public int targets;
    public List<ObjectNode> findings = new ArrayList<>();
    public List<String> log = new ArrayList<>();
    public List<String> warnings = new ArrayList<>();

    @JsonIgnore
    public transient volatile Process process;
    @JsonIgnore
    public transient volatile boolean cancelled;

    public synchronized void addLog(String line) {
        if (line == null) return;
        log.add(line.length() > 2000 ? line.substring(0, 2000) + "…" : line);
        while (log.size() > MAX_LOG) log.remove(0);
    }

    public synchronized void addFinding(ObjectNode f) {
        if (findings.size() < MAX_FINDINGS) findings.add(f);
    }

    public synchronized void warn(String w) {
        if (!warnings.contains(w)) warnings.add(w);
    }

    public boolean finished() {
        return status.equals("done") || status.equals("failed") || status.equals("cancelled");
    }

    /** Compact view for job lists. */
    public synchronized ObjectNode summary() {
        ObjectNode o = Json.obj();
        o.put("id", id);
        o.put("tool", tool);
        o.put("label", label);
        o.put("status", status);
        o.put("command", command);
        if (error != null) o.put("error", error);
        o.put("createdAt", createdAt);
        o.put("startedAt", startedAt);
        o.put("finishedAt", finishedAt);
        o.put("targets", targets);
        o.put("findings", findings.size());
        o.set("warnings", Json.valueToTree(warnings));
        return o;
    }

    public synchronized ObjectNode full() {
        ObjectNode o = summary();
        o.set("findings", Json.valueToTree(findings));
        o.set("log", Json.valueToTree(log));
        return o;
    }
}
