package com.omniburp.code;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Credentials in source code. */
public final class Secrets {
    record Kind(String title, String severity, Pattern pattern) {}

    static final List<Kind> KINDS = List.of(
            // with the key itself, also inside a string literal; code that only mentions the header stays readable
            kind("Private key", "high", "-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
                    + "(?:[A-Za-z0-9+/=\\s\\\\\"'`,:-]{0,10000}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|[A-Za-z0-9+/=\\s\\\\]{40,10000})?"),
            kind("AWS access key", "high", "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"),
            kind("GitHub token", "high", "\\b(?:gh[pousr]_[A-Za-z0-9]{36,80}|github_pat_[A-Za-z0-9_]{50,100})\\b"),
            kind("Slack token", "high", "\\bxox[abeprs]-[0-9A-Za-z-]{10,120}"),
            kind("Slack webhook", "medium", "https://hooks\\.slack\\.com/services/T\\w{6,14}/B\\w{6,14}/\\w{16,40}"),
            kind("Stripe secret key", "high", "\\b[sr]k_live_[0-9A-Za-z]{20,120}"),
            kind("AI provider key", "high", "\\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,200}"),
            kind("SendGrid key", "high", "\\bSG\\.[\\w-]{20,24}\\.[\\w-]{40,46}\\b"),
            kind("npm token", "high", "\\bnpm_[A-Za-z0-9]{36}\\b"),
            kind("Google API key", "low", "\\bAIza[0-9A-Za-z_-]{35}"),
            kind("JSON Web Token", "medium", "\\beyJ[A-Za-z0-9_-]{8,2000}\\.eyJ[A-Za-z0-9_-]{8,4000}\\.[A-Za-z0-9_-]{8,2000}"),
            kind("Credentials in a URL", "high", "\\b[a-z][a-z0-9+]{2,12}://[^/\\s:@\"'`<>${}]{1,64}:[^/\\s:@\"'`<>${}]{3,64}@[\\w.-]+"));

    /** name = "value" with a telling name; needs {@link #plausible} because most matches are labels and placeholders. */
    static final Pattern NAMED = Pattern.compile("(?i)([\\w$-]{0,30}(?:secret|passw(?:or)?d|passphrase|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|encryption[_-]?key)[\\w$-]{0,10})"
            + "[\"']?\\s*(?:[:=]|=>)\\s*[\"'`]([^\"'`\\s]{8,200})[\"'`]");

    private Secrets() {}

    private static Kind kind(String title, String severity, String re) {
        return new Kind(title, severity, Pattern.compile(re));
    }

    /** Whether a value assigned to a password-like name looks like a real credential. */
    static boolean plausible(String v) {
        if (v.matches("(?i).*(your|example|placeholder|change_?me|xxxx|\\*\\*\\*|<|\\$\\{|\\{\\{|process\\.env|password|secret|token|required|invalid|forgot|label|field|input|enter).*")) return false;
        if (v.matches("[A-Za-z]+([._/-][A-Za-z]+)*") || v.matches("[#./].*")) return false;   // words, css selectors, paths
        long distinct = v.chars().distinct().count();
        return distinct >= 6 && v.matches(".*\\d.*") && v.matches(".*[A-Za-z].*");
    }

    /** Hides credentials, keeping enough to recognise them. */
    public static String mask(String s) {
        if (s == null || s.isEmpty()) return s;
        String out = s;
        for (Kind k : KINDS) out = k.pattern.matcher(out).replaceAll(m -> Matcher.quoteReplacement(shorten(m.group())));
        return NAMED.matcher(out).replaceAll(m -> Matcher.quoteReplacement(plausible(m.group(2)) ? m.group().replace(m.group(2), shorten(m.group(2))) : m.group()));
    }

    /** A credential in a text and what is shown in its place. */
    record Span(int from, int to, String shown) {}

    /** The places {@link #mask} would change, in order and without overlaps. */
    static List<Span> spans(String s) {
        List<int[]> l = new ArrayList<>();
        for (Kind k : KINDS) {
            Matcher m = k.pattern.matcher(s);
            while (m.find()) l.add(new int[]{m.start(), m.end()});
        }
        Matcher m = NAMED.matcher(s);
        while (m.find()) if (plausible(m.group(2))) l.add(new int[]{m.start(2), m.end(2)});
        l.sort(java.util.Comparator.comparingInt(x -> x[0]));
        List<Span> out = new ArrayList<>();
        for (int i = 0; i < l.size(); ) {
            int a = l.get(i)[0], b = l.get(i)[1];
            for (i++; i < l.size() && l.get(i)[0] < b; i++) b = Math.max(b, l.get(i)[1]);
            out.add(new Span(a, b, shorten(s.substring(a, b))));
        }
        return out;
    }

    static String shorten(String v) {
        return v.substring(0, Math.min(6, v.length() / 3)) + "…[" + v.length() + " characters hidden]";
    }
}
