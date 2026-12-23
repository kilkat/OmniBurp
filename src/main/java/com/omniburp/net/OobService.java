package com.omniburp.net;

import java.util.List;

/** Out-of-band callbacks: unique host names, and who contacted them. Burp Collaborator inside Burp Suite Professional. */
public interface OobService {
    /** One DNS lookup or HTTP / SMTP contact with a host handed out by {@link #newHost()}. */
    record Interaction(String host, String type, String from, long ts, String detail) {}

    /** Why callbacks cannot be received, or null when they can. */
    String unavailable();

    /** A host name (optionally with port) that nobody else uses. */
    String newHost();

    /** Interactions since the last call. */
    List<Interaction> poll();

    /** Used when there is no Collaborator. */
    OobService NONE = new OobService() {
        @Override
        public String unavailable() {
            return "Needs Burp Collaborator, which is part of Burp Suite Professional";
        }

        @Override
        public String newHost() {
            throw new IllegalStateException(unavailable());
        }

        @Override
        public List<Interaction> poll() {
            return List.of();
        }
    };
}
