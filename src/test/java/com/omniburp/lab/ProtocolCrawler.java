package com.omniburp.lab;

import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.collect.WebSocketRecorder;
import com.omniburp.net.HttpSender;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.RawResponse;

import java.net.URI;
import java.util.ArrayList;

/** Uses {@link ProtocolLab} the way a browser behind Burp would, with everything inside the target scope. */
public final class ProtocolCrawler {
    public static final String BOUNDARY = "----obBoundary42";
    private final ApiRepository repo;
    private final ProtocolLab lab;

    public ProtocolCrawler(ApiRepository repo, ProtocolLab lab) {
        this.repo = repo;
        this.lab = lab;
    }

    public static String multipart(String owner, String content) {
        return "--" + BOUNDARY + "\r\nContent-Disposition: form-data; name=\"owner\"\r\n\r\n" + owner + "\r\n--" + BOUNDARY
                + "\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" + content + "\r\n--" + BOUNDARY + "--\r\n";
    }

    public static String soap(String op, String id) {
        return "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><m:" + op
                + " xmlns:m=\"urn:lab\" version=\"2\"><m:id>" + id + "</m:id></m:" + op + "></soap:Body></soap:Envelope>";
    }

    public void crawl() throws Exception {
        browse("GET", "/search.jsp?q=lamp", null, null, true);
        browse("GET", "/app.js", null, null, false);
        browse("GET", "/jsonp?callback=cb1", null, null, false);
        browse("GET", "/go?next=/home", null, null, true);
        browse("POST", "/upload", "multipart/form-data; boundary=" + BOUNDARY, multipart("alice", "hello"), false);
        browse("POST", "/ws/UserService", "text/xml; charset=utf-8", soap("GetUser", "1"), false);
        browse("POST", "/graphql", "application/json", "{\"operationName\":\"ById\",\"query\":\"query ById($id: ID!) { user(id: $id) { name } }\",\"variables\":{\"id\":1}}", false);
        browse("POST", "/graphql", "application/json", "{\"query\":\"{ userByName(name: \\\"alice\\\") { id } }\"}", false);
        browse("POST", "/Orders.aspx", "application/x-www-form-urlencoded", "__VIEWSTATE=%2FwEP&orderId=1&btnFind=Find", true);
        browse("POST", "/Orders.aspx", "application/x-www-form-urlencoded", "__VIEWSTATE=%2FwEP&orderId=1&btnSave=Save", true);
        browseSocket();
    }

    private void browse(String method, String path, String type, String body, boolean navigation) throws Exception {
        ObservedExchange ex = ObservedExchange.of(method, lab.base() + path, 0, null);
        ex.header("Cookie", "session=alice");
        if (navigation) ex.header("Sec-Fetch-Dest", "document");
        if (body != null) ex.body(type, body);
        URI u = URI.create(lab.base());
        RawResponse r = new JdkHttpSender().send(new HttpSender.Target(u.getHost(), u.getPort(), false), ex.rawRequest());
        ex.status = r.status;
        ex.responseBody = r.body;
        ex.responseHeaders = new ArrayList<>(r.headers);
        ex.inScope = true;
        if (!repo.record(ex)) throw new AssertionError(method + " " + path + " was not collected");
    }

    private void browseSocket() {
        ObservedExchange up = ObservedExchange.of("GET", lab.wsBase() + "/live?room=1", 101, null);
        up.header("Upgrade", "websocket").header("Connection", "Upgrade").header("Cookie", "session=alice").header("Sec-WebSocket-Version", "13");
        up.inScope = true;
        WebSocketRecorder w = new WebSocketRecorder(repo, up);
        long t = System.currentTimeMillis();
        w.text(true, "{\"type\":\"hello\"}", t);
        w.text(false, "{\"type\":\"welcome\"}", t);
        w.text(true, "{\"type\":\"getUser\",\"id\":1}", t);
        w.text(false, "{\"type\":\"user\",\"data\":\"1:alice:alice@lab.test;\"}", t);
        w.text(true, "{\"type\":\"ping\"}", t);
        w.binary(false, new byte[]{1, 2, 3}, t);
    }
}
