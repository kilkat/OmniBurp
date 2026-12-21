package com.omniburp.settings;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.util.Json;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Finds the port of the running Burp proxy listener: first from Burp's own option export (when
 * running inside Burp), then by probing common local ports for Burp's proxy welcome page.
 */
public class BurpProxyDetector {
    private static final int[] COMMON = {8080, 8081, 8082, 8083, 8085, 8088, 8090, 8888, 9090, 8008};

    /** Supplies Burp's project/user options JSON (may return null outside Burp). */
    private final Supplier<List<String>> optionsJson;

    public BurpProxyDetector(Supplier<List<String>> optionsJson) {
        this.optionsJson = optionsJson;
    }

    /** Result of a detection run. */
    public static class Result {
        public Integer port;
        public String host = "127.0.0.1";
        public String source;
        public List<Integer> configured = new ArrayList<>();
        public List<Integer> probedOk = new ArrayList<>();
    }

    public Result detect() {
        Result r = new Result();
        Set<Integer> fromConfig = new LinkedHashSet<>();
        try {
            List<String> blobs = optionsJson.get();
            if (blobs != null) for (String b : blobs) fromConfig.addAll(parseListenerPorts(b));
        } catch (RuntimeException ignored) {
            // option export not available
        }
        r.configured.addAll(fromConfig);
        for (int p : fromConfig) {
            if (isBurp("127.0.0.1", p)) {
                r.port = p;
                r.source = "burp-config";
                r.probedOk.add(p);
                return r;
            }
        }
        if (!fromConfig.isEmpty()) {
            r.port = fromConfig.iterator().next();
            r.source = "burp-config (not reachable)";
        }
        for (int p : COMMON) {
            if (fromConfig.contains(p)) continue;
            if (isBurp("127.0.0.1", p)) {
                r.probedOk.add(p);
                if (r.port == null || r.source.endsWith("(not reachable)")) {
                    r.port = p;
                    r.source = "probe";
                }
                break;
            }
        }
        return r;
    }

    /** Extracts listener ports from Burp's exported options JSON. */
    public static List<Integer> parseListenerPorts(String json) {
        List<Integer> out = new ArrayList<>();
        JsonNode root = Json.tryTree(json);
        if (root == null) return out;
        JsonNode listeners = root.path("proxy").path("request_listeners");
        if (!listeners.isArray()) return out;
        for (JsonNode l : listeners) {
            if (l.has("running") && !l.path("running").asBoolean(true)) continue;
            int port = l.path("listener_port").asInt(0);
            if (port > 0) out.add(port);
        }
        return out;
    }

    /** True if host:port answers like Burp's proxy listener. */
    public static boolean isBurp(String host, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 400);
            s.setSoTimeout(1200);
            OutputStream out = s.getOutputStream();
            out.write(("GET / HTTP/1.0\r\nHost: " + host + ":" + port + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = s.getInputStream();
            byte[] buf = new byte[8192];
            int total = 0, n;
            while (total < buf.length && (n = in.read(buf, total, buf.length - total)) > 0) total += n;
            String resp = new String(buf, 0, total, StandardCharsets.ISO_8859_1);
            return resp.contains("Burp Suite") || resp.contains("Burp Proxy");
        } catch (Exception e) {
            return false;
        }
    }
}
