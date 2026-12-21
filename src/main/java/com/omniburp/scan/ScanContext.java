package com.omniburp.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.net.HttpSender;
import com.omniburp.net.RawRequest;
import com.omniburp.net.RawResponse;
import com.omniburp.settings.AppSettings;
import com.omniburp.settings.BurpProxyDetector;
import com.omniburp.util.Json;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

/** What a check sees while it runs: its targets, options, services, and the job to report into. */
public class ScanContext {
    private final ScanJob job;
    private final ScanJob.CheckRun run;
    private final ScanCheck check;
    private final List<Endpoint> targets;
    private final JsonNode options;
    private final ScanServices services;

    public ScanContext(ScanJob job, ScanJob.CheckRun run, ScanCheck check, List<Endpoint> targets, JsonNode options, ScanServices services) {
        this.job = job;
        this.run = run;
        this.check = check;
        this.targets = targets;
        this.options = options == null ? Json.obj() : options;
        this.services = services;
    }

    public List<Endpoint> targets() {
        return targets;
    }

    public ScanServices services() {
        return services;
    }

    public AppSettings settings() {
        return services.settings();
    }

    public boolean cancelled() {
        return job.cancelled || Thread.currentThread().isInterrupted();
    }

    // ------------------------------------------------------------------ options

    public JsonNode options() {
        return options;
    }

    public boolean optBool(String key, boolean def) {
        JsonNode n = options.get(key);
        return n == null || n.isNull() ? def : n.asBoolean(def);
    }

    public int optInt(String key, int def, int min, int max) {
        JsonNode n = options.get(key);
        int v = n == null || n.isNull() || (n.isTextual() && n.asText().isBlank()) ? def : n.asInt(def);
        return Math.max(min, Math.min(max, v));
    }

    public double optDouble(String key, double def) {
        JsonNode n = options.get(key);
        return n == null || n.isNull() ? def : n.asDouble(def);
    }

    public String optText(String key, String def) {
        JsonNode n = options.get(key);
        return n == null || n.isNull() ? def : n.asText(def).trim();
    }

    public List<String> optList(String key, List<String> def) {
        JsonNode n = options.get(key);
        if (n == null || n.isNull()) return def;
        List<String> out = new ArrayList<>();
        if (n.isArray()) n.forEach(x -> out.add(x.asText()));
        else for (String s : n.asText("").split(",")) if (!s.isBlank()) out.add(s.trim());
        return out;
    }

    // ------------------------------------------------------------------ reporting

    public void log(String line) {
        job.addLog("[" + check.id() + "] " + line);
    }

    public void warn(String w) {
        job.warn(check.name() + ": " + w);
    }

    public void command(String c) {
        job.command(c);
        log("$ " + c);
    }

    public void note(String n) {
        run.note = n;
    }

    public void progress() {
        run.done++;
    }

    public void finding(Finding f) {
        if ((f.request == null || f.request.isEmpty()) && f.endpointId != null) {
            // passive / offline findings: attach the captured exchange they were derived from
            for (Endpoint e : targets) {
                if (e.id.equals(f.endpointId) && e.latest() != null) {
                    f.request = e.latest().request;
                    f.response = e.latest().response;
                    break;
                }
            }
        }
        f.check = check.id();
        f.checkName = check.name();
        f.category = check.category();
        job.addFinding(f);
        run.findings++;
    }

    public void track(Process p) {
        if (p == null) return;
        job.processes.add(p);
        if (job.cancelled) com.omniburp.tools.Procs.kill(p);
    }

    public void untrack(Process p) {
        if (p != null) job.processes.remove(p);
    }

    /** Kills the external processes this job is currently running (used by per-check timeouts). */
    public void killProcesses() {
        for (Process p : job.processes) com.omniburp.tools.Procs.kill(p);
    }

    // ------------------------------------------------------------------ HTTP

    public static HttpSender.Target target(Endpoint ep) {
        return new HttpSender.Target(ep.host, ep.port, "https".equalsIgnoreCase(ep.scheme));
    }

    /** Sends a probe for {@code ep}; the tool marker header is always set so the collector ignores it. */
    public Exchange send(Endpoint ep, RawRequest req) {
        RawRequest r = req.copy();
        r.version = "HTTP/1.1";
        r.setHeader(ApiRepository.TOOL_HEADER, check.id());
        return sendRaw(ep, r.toRaw());
    }

    /** Counts requests a check sent through its own engine (e.g. the IDOR replayer). */
    public void countRequests(int n) {
        job.requests.addAndGet(n);
        run.requests += n;
    }

    public Exchange send(Endpoint ep, String raw) {
        return send(ep, RawRequest.parse(raw));
    }

    private Exchange sendRaw(Endpoint ep, String raw) {
        if (cancelled()) return new Exchange(raw, null, 0, "cancelled");
        job.requests.incrementAndGet();
        run.requests++;
        long t0 = System.nanoTime();
        try {
            RawResponse resp = services.sender().send(target(ep), raw);
            return new Exchange(raw, resp, (System.nanoTime() - t0) / 1_000_000, null);
        } catch (Exception e) {
            return new Exchange(raw, null, (System.nanoTime() - t0) / 1_000_000, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------ external tools

    /** Throws when Burp routing is enabled but nothing listens on the proxy port. */
    public void requireProxy() {
        AppSettings.Data s = settings().get();
        if (!s.proxyEnabled) return;
        try (Socket so = new Socket()) {
            so.connect(new InetSocketAddress(s.proxyHost, s.proxyPort), 800);
        } catch (IOException e) {
            throw new IllegalStateException("Burp proxy " + s.proxyHost + ":" + s.proxyPort
                    + " is not reachable. Use Settings → Auto-detect Burp port, or disable proxy routing.");
        }
    }

    /** Warns when the configured proxy answers but is not Burp (e.g. WSL relay on 8080). */
    public void warnIfNotBurp() {
        AppSettings.Data s = settings().get();
        if (s.proxyEnabled && !BurpProxyDetector.isBurp(s.proxyHost, s.proxyPort)) {
            job.warn("The proxy at " + s.proxyHost + ":" + s.proxyPort + " does not identify as Burp Suite. If tool results hang or all "
                    + "fail, use Settings → Auto-detect Burp port.");
        }
    }
}
