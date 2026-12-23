package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.core.BurpSuiteEdition;
import com.omniburp.net.OobService;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Burp Collaborator, using whatever server the user configured in Burp. */
public final class CollaboratorOob implements OobService {
    private final MontoyaApi api;
    private final Map<String, String> hostById = new ConcurrentHashMap<>();
    private CollaboratorClient client;

    public CollaboratorOob(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public String unavailable() {
        try {
            return api.burpSuite().version().edition() == BurpSuiteEdition.COMMUNITY_EDITION ? NONE.unavailable() : null;
        } catch (RuntimeException | LinkageError e) {
            return "Burp Collaborator is not available: " + e.getMessage();
        }
    }

    private synchronized CollaboratorClient client() {
        if (client == null) client = api.collaborator().createClient();
        return client;
    }

    @Override
    public String newHost() {
        CollaboratorPayload p = client().generatePayload();
        String host = p.toString();
        hostById.put(p.id().toString(), host);
        return host;
    }

    @Override
    public List<OobService.Interaction> poll() {
        if (client == null) return List.of();
        List<OobService.Interaction> out = new ArrayList<>();
        for (burp.api.montoya.collaborator.Interaction i : client().getAllInteractions()) {
            String host = hostById.get(i.id().toString());
            if (host == null) continue;
            String detail = i.httpDetails().map(h -> h.requestResponse().request().toString())
                    .orElseGet(() -> i.dnsDetails().map(d -> "DNS " + d.queryType() + " query").orElse(""));
            out.add(new OobService.Interaction(host, i.type().toString(), i.clientIp().getHostAddress(), i.timeStamp().toInstant().toEpochMilli(), Text.truncate(detail, 2000)));
        }
        return out;
    }
}
