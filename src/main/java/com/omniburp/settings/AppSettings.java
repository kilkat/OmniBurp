package com.omniburp.settings;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.net.InetSocketAddress;
import com.omniburp.model.Header;

import java.util.ArrayList;
import java.util.List;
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
        /** Empty until the first run: the first model the account's own list offers. */
        public String aiCodexModel = "";
        public String aiClaudeEffort = "high";
        public String aiCodexEffort = "high";
        /** Codex --cyber-access-program value, or "" to let the account decide. */
        public String aiCodexProgram = "";
        public String claudePath = "";
        public String codexPath = "";
        /** Markdown file or skill folder with the operator's own audit instructions. */
        public String aiGuidePath = "";

        /** Static analysis engines for the Code view. */
        public String semgrepPath = "";
        public String codeqlPath = "";
        /** Semgrep rule sources: registry packs (p/…), files or folders, separated by commas. */
        public String semgrepConfig = "p/default";

        /** Bug bounty program: its rules for the AI, and headers every request must carry. */
        public String programRules = "";
        public String programHeaders = "";
        public int aiMaxRequests = 3000;
        public int aiMaxMinutes = 30;
        /** Mask session cookies, tokens and passwords before captured traffic is shown to a model. */
        public boolean aiRedact = true;
    }

    private final SettingsStore store;
    private Data data = new Data();
    private List<Header> headers;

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
        if (d.semgrepConfig == null || d.semgrepConfig.isBlank()) d.semgrepConfig = "p/default";
        // "auto" only works with usage metrics switched on, and a leading dash would be read as an option
        for (String c : d.semgrepConfig.split("[,\\s]+")) if (c.equals("auto") || c.startsWith("-")) throw new IllegalArgumentException("semgrepConfig: use a pack such as p/default, a file or a folder");
        parseHeaders(d.programHeaders);
        if (d.programRules != null && d.programRules.length() > 20_000) throw new IllegalArgumentException("programRules is limited to 20,000 characters");
        if (d.aiMaxMinutes < 1 || d.aiMaxMinutes > 600) throw new IllegalArgumentException("aiMaxMinutes must be 1-600");
        data = d;
        headers = null;
        store.save(Json.write(data));
        return get();
    }

    /** Headers every request to a target must carry, one "Name: value" per line. */
    static List<Header> parseHeaders(String text) {
        List<Header> l = new ArrayList<>();
        for (String line : text == null ? new String[0] : text.split("\\R")) {
            if (line.isBlank()) continue;
            int c = line.indexOf(':');
            String n = c < 0 ? "" : line.substring(0, c).trim(), v = c < 0 ? "" : line.substring(c + 1).trim();
            if (!n.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+") || v.isEmpty() || n.matches("(?i)host|content-length|transfer-encoding|connection")) throw new IllegalArgumentException("Program headers: write \"Name: value\", one per line");
            l.add(new Header(n, v));
        }
        return List.copyOf(l);
    }

    public synchronized List<Header> programHeaders() {
        if (headers == null) headers = parseHeaders(data.programHeaders);
        return headers;
    }

    /** Requests per second over all tools; 0 means unlimited. */
    public synchronized int rate() {
        return data.rate;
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
