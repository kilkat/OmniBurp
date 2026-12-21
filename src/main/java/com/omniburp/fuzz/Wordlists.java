package com.omniburp.fuzz;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.omniburp.util.Json;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Bundled wordlists (resources under /wordlists). */
public final class Wordlists {
    public static final Map<String, String> BUILTIN = new LinkedHashMap<>();

    static {
        BUILTIN.put("ids", "Numeric ids 0-1000 plus boundary values");
        BUILTIN.put("usernames", "Common usernames / account names");
        BUILTIN.put("common-values", "Type-confusion and edge values (null, -1, arrays, …)");
    }

    private static final Map<String, List<String>> CACHE = new LinkedHashMap<>();

    private Wordlists() {}

    public static synchronized List<String> load(String name) {
        if (!BUILTIN.containsKey(name)) throw new IllegalArgumentException("Unknown wordlist: " + name);
        return CACHE.computeIfAbsent(name, n -> {
            List<String> out = new ArrayList<>();
            try (InputStream in = Wordlists.class.getResourceAsStream("/wordlists/" + n + ".txt")) {
                if (in == null) return out;
                BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    out.add(line);
                }
            } catch (Exception ignored) {
                // resource missing
            }
            return List.copyOf(out);
        });
    }

    public static ArrayNode describe() {
        ArrayNode a = Json.arr();
        BUILTIN.forEach((n, d) -> a.addObject().put("name", n).put("description", d).put("size", load(n).size()));
        return a;
    }
}
