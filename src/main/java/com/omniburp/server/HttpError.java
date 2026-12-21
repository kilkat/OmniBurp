package com.omniburp.server;

/** An error with an HTTP status. */
public class HttpError extends RuntimeException {
    public final int status;

    public HttpError(int status, String message) {
        super(message);
        this.status = status;
    }
}
