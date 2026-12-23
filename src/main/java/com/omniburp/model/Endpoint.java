package com.omniburp.model;

import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** A templated API operation (method + origin + path template) aggregated across observed calls. */
public class Endpoint {
    public static final int MAX_SAMPLES = 5;
    public static final int MAX_MESSAGES = 100;

    public String id;
    public String method;
    public String scheme;
    public String host;
    public int port;
    public String origin;
    public String path;                    // template, e.g. /users/{userId}
    /** What this traffic is: api, graphql, soap, page, static, preflight, stream or websocket. */
    public String kind = "api";
    /** Operation multiplexed over the URL (GraphQL operation, SOAP action, WebForms postback, WebSocket message type), or null. */
    public String operation;
    public Map<String, Param> params = new LinkedHashMap<>();
    public String requestContentType;
    public ObjectNode requestSchema;
    public Map<String, ResponseInfo> responses = new TreeMap<>();
    public int hits;
    public int authHits;
    public int anonHits;
    public int anonSuccessHits;
    public long firstSeen;
    public long lastSeen;
    public Set<String> authTypes = new TreeSet<>();
    public Set<String> sessionTags = new TreeSet<>();
    public Boolean inScope;
    public boolean external;
    public Set<String> flags = new TreeSet<>();
    /** Content traits found while recording (jwt, serialized, encoded); merged into flags. */
    public Set<String> traits = new TreeSet<>();
    public List<Sample> samples = new ArrayList<>();
    /** Latest WebSocket messages, both directions (websocket endpoints only). */
    public List<WsMessage> messages = new ArrayList<>();

    /** Per-status response aggregate. */
    public static class ResponseInfo {
        public int count;
        public String contentType;
        public ObjectNode schema;
    }

    /** A captured request/response for this endpoint. */
    public static class Sample {
        public long ts;
        public String url;
        public int status;
        public String sessionTag;
        public String request;
        public String response;
    }

    public Sample latest() {
        return samples.isEmpty() ? null : samples.get(samples.size() - 1);
    }

    /** Path plus the multiplexed operation, for labels. */
    public String display() {
        return operation == null ? path : path + " · " + operation;
    }

    public boolean webSocket() {
        return "websocket".equals(kind);
    }

    public Endpoint copy(boolean withSamples) {
        Endpoint e = new Endpoint();
        e.id = id;
        e.method = method;
        e.scheme = scheme;
        e.host = host;
        e.port = port;
        e.origin = origin;
        e.path = path;
        e.kind = kind;
        e.operation = operation;
        params.forEach((k, v) -> e.params.put(k, v.copy()));
        e.requestContentType = requestContentType;
        e.requestSchema = requestSchema == null ? null : requestSchema.deepCopy();
        responses.forEach((k, v) -> {
            ResponseInfo r = new ResponseInfo();
            r.count = v.count;
            r.contentType = v.contentType;
            r.schema = v.schema == null ? null : v.schema.deepCopy();
            e.responses.put(k, r);
        });
        e.hits = hits;
        e.authHits = authHits;
        e.anonHits = anonHits;
        e.anonSuccessHits = anonSuccessHits;
        e.firstSeen = firstSeen;
        e.lastSeen = lastSeen;
        e.authTypes = new TreeSet<>(authTypes);
        e.sessionTags = new TreeSet<>(sessionTags);
        e.inScope = inScope;
        e.external = external;
        e.flags = new TreeSet<>(flags);
        e.traits = new TreeSet<>(traits);
        if (withSamples) {
            e.samples = new ArrayList<>(samples);
            e.messages = new ArrayList<>(messages);
        }
        return e;
    }
}
