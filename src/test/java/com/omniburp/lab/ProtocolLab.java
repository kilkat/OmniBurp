package com.omniburp.lab;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.net.BodyFormat;
import com.omniburp.util.Json;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Vulnerable endpoints that are not plain JSON APIs: server-rendered pages, multipart uploads, SOAP, GraphQL, JSONP, ASP.NET style
 * postbacks and a WebSocket. Loopback only.
 */
public final class ProtocolLab implements AutoCloseable {
    private final HttpServer http;
    private final ServerSocket ws;
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "protocol-lab");
        t.setDaemon(true);
        return t;
    });
    private final Connection db;

    public ProtocolLab() throws Exception {
        db = DriverManager.getConnection("jdbc:h2:mem:plab" + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1");
        try (Statement s = db.createStatement()) {
            s.execute("CREATE TABLE users(id INT PRIMARY KEY, name VARCHAR(80), email VARCHAR(80))");
            s.execute("INSERT INTO users VALUES (1,'alice','alice@lab.test'),(2,'bob','bob@lab.test'),(3,'carol','carol@lab.test')");
        }
        http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 64);
        http.setExecutor(pool);
        http.createContext("/", this::handle);
        http.start();
        ws = new ServerSocket(0, 64, InetAddress.getLoopbackAddress());
        pool.submit(this::accept);
    }

    public String base() {
        return "http://127.0.0.1:" + http.getAddress().getPort();
    }

    public String wsBase() {
        return "http://127.0.0.1:" + ws.getLocalPort();
    }

    public int wsPort() {
        return ws.getLocalPort();
    }

    @Override
    public void close() {
        http.stop(0);
        pool.shutdownNow();
        try {
            ws.close();
            db.close();
        } catch (IOException | SQLException ignored) {
            // shutting down
        }
    }

    /** The bug every handler shares: the value is concatenated into the statement. */
    private String lookup(String column, String literal) {
        try (Statement s = db.createStatement();
             ResultSet r = s.executeQuery("SELECT id, name, email FROM users WHERE " + column + " = " + literal)) {
            StringBuilder sb = new StringBuilder();
            while (r.next()) sb.append(r.getInt(1)).append(':').append(r.getString(2)).append(':').append(r.getString(3)).append(';');
            return sb.length() == 0 ? "no rows" : sb.toString();
        } catch (SQLException e) {
            return "org.h2.jdbc.JdbcSQLSyntaxErrorException: " + e.getMessage();
        }
    }

    // ------------------------------------------------------------------ HTTP

    private void handle(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        byte[] raw = ex.getRequestBody().readAllBytes();
        String body = new String(raw, StandardCharsets.UTF_8);
        String ct = String.valueOf(ex.getRequestHeaders().getFirst("Content-Type"));
        Map<String, String> q = pairs(ex.getRequestURI().getRawQuery());
        switch (path) {
            case "/search.jsp" -> reply(ex, 200, "text/html", "<html><title>Search</title><p>Results for " + q.getOrDefault("q", "") + "</p></html>");
            case "/upload" -> {
                Map<String, String> f = new HashMap<>();
                BodyFormat.fields(ct, body).forEach(x -> f.put(x.name(), x.value()));
                reply(ex, 200, "text/plain", "owner=" + lookup("name", "'" + f.getOrDefault("owner", "") + "'") + " file=" + f.getOrDefault("doc@filename", "?").length());
            }
            case "/ws/UserService" -> {
                Matcher m = Pattern.compile("<(?:\\w+:)?id>(.*?)</(?:\\w+:)?id>", Pattern.DOTALL).matcher(body);
                String id = m.find() ? m.group(1).replace("&apos;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&amp;", "&") : "0";
                reply(ex, 200, "text/xml", "<Envelope><Body><r>" + lookup("id", id) + "</r></Body></Envelope>");
            }
            case "/graphql" -> {
                JsonNode n = Json.tryTree(body);
                String doc = n.path("query").asText();
                Matcher m = Pattern.compile("userByName\\(name:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(doc);
                String v = m.find() ? m.group(1).replace("\\\"", "\"").replace("\\\\", "\\") : n.path("variables").path("id").asText("0");
                reply(ex, 200, "application/json", Json.write(Json.obj().put("data", doc.contains("userByName") ? lookup("name", "'" + v + "'") : lookup("id", v))));
            }
            case "/jsonp" -> reply(ex, 200, "application/javascript", q.getOrDefault("callback", "cb") + "({\"ok\":true})");
            case "/Orders.aspx" -> {
                Map<String, String> f = pairs(body);
                reply(ex, 200, "text/html", "<html>" + (f.containsKey("btnFind") ? lookup("id", f.getOrDefault("orderId", "0")) : "saved") + "</html>");
            }
            case "/go" -> {
                ex.getResponseHeaders().set("Location", q.getOrDefault("next", "/"));
                reply(ex, 302, "text/plain", "");
            }
            case "/app.js" -> reply(ex, 200, "application/javascript", "console.log('v1')");
            case "/slow" -> {
                try {
                    Thread.sleep(400);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                reply(ex, 200, "text/plain", "late");
            }
            default -> reply(ex, 404, "text/plain", "not found");
        }
    }

    private static void reply(HttpExchange ex, int status, String type, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
        try (OutputStream o = ex.getResponseBody()) {
            o.write(b);
        }
    }

    private static Map<String, String> pairs(String qs) {
        Map<String, String> m = new LinkedHashMap<>();
        if (qs == null) return m;
        for (String p : qs.split("&")) {
            int i = p.indexOf('=');
            if (i > 0) m.put(URLDecoder.decode(p.substring(0, i), StandardCharsets.UTF_8), URLDecoder.decode(p.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }

    // ------------------------------------------------------------------ WebSocket (RFC 6455, small text frames)

    private void accept() {
        while (!ws.isClosed()) {
            try {
                Socket s = ws.accept();
                pool.submit(() -> serve(s));
            } catch (IOException e) {
                return;
            }
        }
    }

    private void serve(Socket s) {
        try (s) {
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            StringBuilder head = new StringBuilder();
            while (head.indexOf("\r\n\r\n") < 0) head.append((char) in.readUnsignedByte());
            Matcher k = Pattern.compile("(?im)^Sec-WebSocket-Key:\\s*(\\S+)").matcher(head);
            if (!k.find() || !head.toString().contains("session=")) {
                out.write("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                return;
            }
            String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                    .digest((k.group(1) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
            out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            boolean hello = false;
            while (true) {
                int b0 = in.readUnsignedByte();
                int len = in.readUnsignedByte() & 0x7f;
                if (len == 126) len = in.readUnsignedShort();
                else if (len == 127) len = (int) in.readLong();
                byte[] mask = in.readNBytes(4);
                byte[] data = in.readNBytes(len);
                for (int i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
                if ((b0 & 0x0f) == 8) return;
                if ((b0 & 0x0f) != 1) continue;
                JsonNode n = Json.tryTree(new String(data, StandardCharsets.UTF_8));
                if (n == null) {
                    frame(out, "{\"error\":\"bad json\"}");
                } else if ("hello".equals(n.path("type").asText())) {
                    hello = true;
                    frame(out, "{\"type\":\"welcome\"}");
                } else if (!hello) {
                    frame(out, "{\"error\":\"say hello first\"}");   // proves that replays repeat the prelude
                } else if ("getUser".equals(n.path("type").asText())) {
                    frame(out, Json.write(Json.obj().put("type", "user").put("data", lookup("id", n.path("id").asText()))));
                } else {
                    frame(out, "{\"type\":\"ok\"}");
                }
            }
        } catch (Exception ignored) {
            // client gone
        }
    }

    private static synchronized void frame(OutputStream out, String text) throws IOException {
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        out.write(0x81);
        if (b.length < 126) {
            out.write(b.length);
        } else {
            out.write(126);
            out.write(b.length >> 8);
            out.write(b.length & 0xff);
        }
        out.write(b);
        out.flush();
    }
}
