package com.omniburp.idor;

import com.omniburp.model.Header;

import java.util.ArrayList;
import java.util.List;

/** A test identity: auth headers (cookies, bearer tokens, API keys) plus a privilege level. */
public class IdorSession {
    public String id;
    public String name;
    /** Higher is more privileged (0 = anonymous, 1 = user, 2 = admin, …). */
    public int privilege = 1;
    public List<Header> headers = new ArrayList<>();
    public boolean anonymous;
    public String notes;

    /** Parses "Name: value" lines into headers. */
    public static List<Header> parseHeaders(String text) {
        List<Header> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\\r?\\n")) {
            int c = line.indexOf(':');
            if (c <= 0) continue;
            String n = line.substring(0, c).trim();
            String v = line.substring(c + 1).trim();
            if (!n.isEmpty()) out.add(new Header(n, v));
        }
        return out;
    }
}
