package com.omniburp.scan;

import com.omniburp.net.RawResponse;

/** One probe sent by a check: the raw request and the response (or the error). */
public record Exchange(String request, RawResponse response, long ms, String error) {
    public boolean ok() {
        return response != null;
    }

    public int status() {
        return response == null ? 0 : response.status;
    }

    public String body() {
        return response == null || response.body == null ? "" : response.body;
    }

    public boolean success() {
        return status() >= 200 && status() < 300;
    }
}
