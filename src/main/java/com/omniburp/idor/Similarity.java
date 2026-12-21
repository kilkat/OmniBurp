package com.omniburp.idor;

import java.util.HashSet;
import java.util.Set;

/** Response similarity: blend of length ratio and token-set Jaccard index. */
public final class Similarity {
    private Similarity() {}

    public static double score(String a, String b) {
        if (a == null) a = "";
        if (b == null) b = "";
        if (a.isEmpty() && b.isEmpty()) return 1.0;
        double len = (double) Math.min(a.length(), b.length()) / Math.max(1, Math.max(a.length(), b.length()));
        double jac = jaccard(tokens(a), tokens(b));
        return 0.4 * len + 0.6 * jac;
    }

    static Set<String> tokens(String s) {
        Set<String> out = new HashSet<>();
        for (String t : s.split("[^\\p{L}\\p{N}_@.-]+")) {
            if (t.length() >= 2) out.add(t);
            if (out.size() > 20000) break;
        }
        return out;
    }

    static double jaccard(Set<String> a, Set<String> b) {
        if (a.isEmpty() && b.isEmpty()) return 1.0;
        Set<String> inter = new HashSet<>(a);
        inter.retainAll(b);
        Set<String> union = new HashSet<>(a);
        union.addAll(b);
        return union.isEmpty() ? 0 : (double) inter.size() / union.size();
    }
}
