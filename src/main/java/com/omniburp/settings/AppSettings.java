package com.omniburp.settings;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.net.InetSocketAddress;
import java.util.Set;

/** Global settings shared by every engine (ffuf, nuclei, sstimap, IDOR replay). */
public class AppSettings {
    /** Serialisable snapshot. */
    public static class Data {
        public String proxyHost = "127.0.0.1";
        public int proxyPort = 8080;
        public boolean proxyEnabled = true;
        public String ffufPath = "";
        public String nucleiPath = "";
        public String sstimapPath = "";
        public String sqlmapPath = "";
        public String ysoserialPath = "";
        public String javaPath = "";
        public String pythonPath = "";
        public int threads = 20;
        public int rate = 0;
        public int timeoutSec = 10;
        public boolean autoDetectProxy = true;
        /**
         * What to collect. "scope": everything inside Burp's target scope and nothing outside it (API-like traffic only while no
         * scope is defined). "all": every exchange regardless of scope. "api": API-like calls regardless of scope.
         */
        public String captureMode = "scope";

        /** AI layer. */
        public String aiProvider = "claude";
        public String aiClaudeModel = "claude-opus-5-6";
        public String aiCodexModel = "gpt-6-astra";
        public String aiClaudeEffort = "high";
        public String aiCodexEffort = "high";
        /** Codex --cyber-access-program value, or "" to let the account decide. */
        public String aiCodexProgram = "";
        public String claudePath = "";
        public String codexPath = "";
        public int aiMaxRequests = 3000;
        public int aiMaxMinutes = 30;
        /** Mask session cookies, tokens and passwords before captured traffic is shown to a model. */
        public boolean aiRedact = true;
    }

    private final SettingsStore store;
    private Data data = new Data();

    public AppSettings(SettingsStore store) {
        this.store = store;
        String s = store.load();
        if (s != null && !s.isBlank()) {
            try {
                data = Json.read(s, Data.class);
            } catch (RuntimeException ignored) {
                data = new Data();
            }
        }
    }

    public synchronized Data get() {
        return Json.read(Json.write(data), Data.class);
    }

    public synchronized ObjectNode toJson() {
        return (ObjectNode) Json.valueToTree(data);
    }

    /** Applies the known fields present in {@code patch} and persists. */
    public synchronized Data update(JsonNode patch) {
        ObjectNode merged = (ObjectNode) Json.valueToTree(data);
        patch.fields().forEachRemaining(e -> {
            if (merged.has(e.getKey())) merged.set(e.getKey(), e.getValue());
        });
        Data d = Json.convert(merged, Data.class);
        if (d.proxyPort <= 0 || d.proxyPort > 65535) throw new IllegalArgumentException("proxyPort out of range");
        if (d.threads <= 0 || d.threads > 500) throw new IllegalArgumentException("threads must be 1-500");
        if (d.timeoutSec <= 0 || d.timeoutSec > 600) throw new IllegalArgumentException("timeoutSec must be 1-600");
        if (d.rate < 0) throw new IllegalArgumentException("rate must be >= 0");
        if (d.proxyHost == null || d.proxyHost.isBlank()) d.proxyHost = "127.0.0.1";
        if (!Set.of("scope", "all", "api").contains(d.captureMode)) throw new IllegalArgumentException("captureMode must be scope, all or api");
        if (d.aiMaxRequests < 1 || d.aiMaxRequests > 1_000_000) throw new IllegalArgumentException("aiMaxRequests must be 1-1000000");
        if (d.aiMaxMinutes < 1 || d.aiMaxMinutes > 600) throw new IllegalArgumentException("aiMaxMinutes must be 1-600");
        data = d;
        store.save(Json.write(data));
        return get();
    }

    public synchronized void setProxyPort(int port) {
        data.proxyPort = port;
        store.save(Json.write(data));
    }

    /** Proxy URL for external tools, or null when routing through Burp is disabled. */
    public synchronized String proxyUrl() {
        return data.proxyEnabled ? "http://" + data.proxyHost + ":" + data.proxyPort : null;
    }

    public synchronized InetSocketAddress proxyAddress() {
        return data.proxyEnabled ? InetSocketAddress.createUnresolved(data.proxyHost, data.proxyPort) : null;
    }
}
