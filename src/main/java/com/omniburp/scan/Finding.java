package com.omniburp.scan;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.model.Endpoint;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.List;

/** A normalised scanner finding, whatever check or external tool produced it. */
public class Finding {
    public static final List<String> SEVERITIES = List.of("critical", "high", "medium", "low", "info");

    public String id;
    public String check;
    public String checkName;
    public String category;
    public String severity = "info";
    public String confidence = "firm";      // certain, firm, tentative
    public String title;
    public String endpointId;
    public String method;
    public String host;
    public String url;
    public String location;                 // insertion point, e.g. query:id
    public String payload;
    public String evidence;
    public String detail;
    public String remediation;
    public String request;
    public String response;
    public ObjectNode extra;
    public long ts = System.currentTimeMillis();

    public static Finding of(String severity, String title) {
        Finding f = new Finding();
        f.severity = severity;
        f.title = title;
        return f;
    }

    public Finding endpoint(Endpoint e) {
        if (e != null) {
            endpointId = e.id;
            method = e.method;
            host = e.host;
            url = e.latest() != null ? e.latest().url : e.origin + e.path;
        }
        return this;
    }

    public Finding confidence(String c) {
        confidence = c;
        return this;
    }

    public Finding at(String location, String payload) {
        this.location = location;
        this.payload = payload;
        return this;
    }

    public Finding evidence(String e) {
        evidence = Text.truncate(e, 2000);
        return this;
    }

    public Finding detail(String d) {
        detail = d;
        return this;
    }

    public Finding remediation(String r) {
        remediation = r;
        return this;
    }

    public Finding exchange(Exchange x) {
        if (x != null) {
            request = Text.truncate(x.request(), 40_000);
            response = x.response() == null ? x.error() : Text.truncate(x.response().toRaw(), 60_000);
        }
        return this;
    }

    public Finding extra(String k, String v) {
        if (extra == null) extra = Json.obj();
        if (v != null) extra.put(k, v);
        return this;
    }

    public static int rank(String severity) {
        int i = SEVERITIES.indexOf(severity);
        return i < 0 ? 99 : i;
    }
}
