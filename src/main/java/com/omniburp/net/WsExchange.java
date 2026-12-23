package com.omniburp.net;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.model.Header;
import com.omniburp.util.Json;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Makes WebSocket messages look like request / response pairs. A captured message is stored as the upgrade request with the
 * message as its body; sending such a request opens a new socket, repeats the messages that preceded it on the original
 * connection ({@link #PRELUDE_HEADER}), sends the body and returns the server's replies as the response body. Every check and
 * the fuzzer therefore work on WebSockets without knowing about them.
 */
public final class WsExchange {
    /** Base64 JSON array of the client messages to send first. Never leaves OmniBurp. */
    public static final String PRELUDE_HEADER = "X-OmniBurp-WS-Prelude";
    static final long FIRST_REPLY_MS = 3000;
    static final long QUIET_MS = 250;
    static final long TOTAL_MS = 6000;

    private WsExchange() {}

    /** An open socket. */
    public interface Socket extends AutoCloseable {
        void send(String text) throws Exception;

        @Override
        void close();
    }

    /** Opens WebSockets: Burp's stack inside Burp, the JDK client elsewhere. Received text goes to {@code inbox}. */
    public interface Connector {
        /** Returns the socket, or throws {@link Refused} when the server did not switch protocols. */
        Socket open(HttpSender.Target target, RawRequest upgrade, LinkedBlockingQueue<String> inbox) throws Exception;
    }

    /** The server answered the upgrade with an ordinary HTTP response. */
    public static final class Refused extends Exception {
        public final transient RawResponse response;

        public Refused(RawResponse response) {
            super("WebSocket upgrade refused: HTTP " + response.status);
            this.response = response;
        }
    }

    public static boolean isUpgrade(RawRequest r) {
        return "websocket".equalsIgnoreCase(r.header("Upgrade"));
    }

    public static String encodePrelude(List<String> messages) {
        return Base64.getEncoder().encodeToString(Json.write(Json.valueToTree(messages)).getBytes(StandardCharsets.UTF_8));
    }

    static List<String> prelude(RawRequest r) {
        return decodePrelude(r.header(PRELUDE_HEADER));
    }

    /** Also takes the array as it is, which is how a masked request shows it. */
    public static List<String> decodePrelude(String h) {
        List<String> out = new ArrayList<>();
        if (h == null || h.isBlank()) return out;
        try {
            JsonNode n = Json.tryTree(h.trim().startsWith("[") ? h : new String(Base64.getDecoder().decode(h.trim()), StandardCharsets.UTF_8));
            if (n != null) n.forEach(x -> out.add(x.asText()));
        } catch (IllegalArgumentException ignored) {
            // edited by hand
        }
        return out;
    }

    static RawResponse run(Connector connector, HttpSender.Target target, RawRequest req) throws Exception {
        LinkedBlockingQueue<String> inbox = new LinkedBlockingQueue<>(2000);
        RawRequest upgrade = req.copy();
        upgrade.body = "";
        upgrade.removeHeader(PRELUDE_HEADER);
        upgrade.removeHeader("Content-Length");
        long t0 = System.nanoTime();
        RawResponse out = new RawResponse();
        try (Socket s = connector.open(target, upgrade, inbox)) {
            for (String m : prelude(req)) {
                s.send(m);
                drain(inbox, 400);
            }
            boolean message = req.body != null && !req.body.isEmpty();
            if (message) {
                inbox.clear();
                t0 = System.nanoTime();
                s.send(req.body);
            }
            List<String> replies = drain(inbox, message ? FIRST_REPLY_MS : 500);
            out.status = message ? 200 : 101;
            out.body = String.join("\n", replies);
            out.headers.add(new Header("X-OmniBurp-WebSocket", replies.size() + " message(s) received"));
            if (Json.tryTree(out.body) != null) out.headers.add(new Header("Content-Type", "application/json"));
        } catch (Refused e) {
            out = e.response;
        }
        out.durationMs = (System.nanoTime() - t0) / 1_000_000;
        return out;
    }

    /** Waits up to {@code firstMs} for a message, then collects until the socket has been quiet for a moment. */
    private static List<String> drain(LinkedBlockingQueue<String> inbox, long firstMs) throws InterruptedException {
        List<String> out = new ArrayList<>();
        long end = System.nanoTime() + TOTAL_MS * 1_000_000;
        String m = inbox.poll(firstMs, TimeUnit.MILLISECONDS);
        while (m != null && out.size() < 200) {
            out.add(m);
            if (System.nanoTime() > end) break;
            m = inbox.poll(QUIET_MS, TimeUnit.MILLISECONDS);
        }
        return out;
    }
}
