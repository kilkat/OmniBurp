package com.omniburp.model;

/** Where a parameter lives in an HTTP request. */
public enum ParamLocation {
    PATH, QUERY, HEADER, COOKIE, BODY;

    public String openApiName() {
        return switch (this) {
            case PATH -> "path";
            case QUERY -> "query";
            case HEADER -> "header";
            case COOKIE -> "cookie";
            case BODY -> "body";
        };
    }
}
