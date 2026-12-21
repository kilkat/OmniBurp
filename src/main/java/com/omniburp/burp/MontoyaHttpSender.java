package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.omniburp.model.Header;
import com.omniburp.net.HttpSender;
import com.omniburp.net.RawResponse;

/** Sends requests through Burp's own HTTP stack (respects Burp's upstream/TLS settings). */
public class MontoyaHttpSender implements HttpSender {
    private final MontoyaApi api;

    public MontoyaHttpSender(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public RawResponse send(Target target, String rawRequest) {
        HttpService svc = HttpService.httpService(target.host(), target.port(), target.secure());
        HttpRequest req = HttpRequest.httpRequest(svc, rawRequest);
        long t0 = System.nanoTime();
        HttpRequestResponse rr = api.http().sendRequest(req);
        HttpResponse resp = rr.response();
        if (resp == null) throw new IllegalStateException("No response from " + target.baseUrl());
        RawResponse out = new RawResponse();
        out.durationMs = (System.nanoTime() - t0) / 1_000_000;
        out.status = resp.statusCode();
        out.version = resp.httpVersion();
        for (HttpHeader h : resp.headers()) out.headers.add(new Header(h.name(), h.value()));
        out.body = resp.bodyToString();
        return out;
    }
}
