package com.omniburp.model;

import com.omniburp.util.Text;

import java.util.LinkedHashSet;

/** A parameter observed on an endpoint, with inferred type and example values. */
public class Param {
    public static final int MAX_EXAMPLES = 8;

    public String name;
    public ParamLocation location;
    public String type = "string";
    public String format;
    public LinkedHashSet<String> examples = new LinkedHashSet<>();
    public int seen;

    public Param() {}

    public Param(String name, ParamLocation location) {
        this.name = name;
        this.location = location;
    }

    public String key() {
        return location + ":" + name;
    }

    public void observe(String value) {
        seen++;
        if (value == null) return;
        String t = Text.inferType(value);
        if (seen == 1 || examples.isEmpty()) {
            type = t;
        } else if (!type.equals(t)) {
            // widen: integer+number -> number, anything else -> string
            if ((type.equals("integer") && t.equals("number")) || (type.equals("number") && t.equals("integer"))) {
                type = "number";
            } else {
                type = "string";
            }
        }
        String f = Text.inferFormat(value);
        if (examples.isEmpty()) format = f;
        else if (format != null && !format.equals(f)) format = null;
        if (examples.size() < MAX_EXAMPLES) examples.add(Text.truncate(value, 200));
    }

    public Param copy() {
        Param p = new Param(name, location);
        p.type = type;
        p.format = format;
        p.examples = new LinkedHashSet<>(examples);
        p.seen = seen;
        return p;
    }
}
