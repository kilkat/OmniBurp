package com.omniburp.fuzz;

import com.omniburp.model.ParamLocation;

/** A place in a request where a payload can be injected. */
public class InsertionPoint {
    public String key;            // stable id, e.g. "QUERY:uid", "PATH:userId", "BODY:/user/id"
    public ParamLocation location;
    public String name;
    public String original;
    public int index = -1;        // path segment index for PATH points
    public boolean idLike;

    public InsertionPoint() {}

    public InsertionPoint(ParamLocation location, String name, String original) {
        this.location = location;
        this.name = name;
        this.original = original;
        this.key = location + ":" + name;
    }

    public String label() {
        return location.name().toLowerCase() + ":" + name;
    }
}
