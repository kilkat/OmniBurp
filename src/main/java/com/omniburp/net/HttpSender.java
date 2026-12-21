package com.omniburp.net;

/**
 * Sends a raw HTTP request. In Burp this goes through Montoya's HTTP stack; in tests and the
 * DevServer it uses the JDK client. Engine code depends only on this interface.
 */
public interface HttpSender {
    RawResponse send(Target target, String rawRequest) throws Exception;

    /** Connection target. */
    record Target(String host, int port, boolean secure) {
        public String baseUrl() {
            boolean def = (secure && port == 443) || (!secure && port == 80);
            return (secure ? "https" : "http") + "://" + host + (def ? "" : ":" + port);
        }
    }
}
