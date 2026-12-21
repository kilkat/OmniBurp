package com.omniburp.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Pattern;

/** Small string helpers. */
public final class Text {
    private static final SecureRandom RNG = new SecureRandom();
    private static final Pattern UUID = Pattern.compile(
            "(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Pattern INT = Pattern.compile("^-?\\d{1,18}$");
    private static final Pattern NUM = Pattern.compile("^-?\\d+\\.\\d+$");
    private static final Pattern HEX = Pattern.compile("(?i)^[0-9a-f]{16,}$");
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s/]+@[^@\\s/]+\\.[a-zA-Z]{2,}$");
    private static final Pattern DATE = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}([T ][\\d:.]+(Z|[+-]\\d{2}:?\\d{2})?)?$");

    private Text() {}

    public static String sha1(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String shortId(String s) {
        return sha1(s).substring(0, 12);
    }

    public static String randomToken(int bytes) {
        byte[] b = new byte[bytes];
        RNG.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    public static boolean isUuid(String s) {
        return s != null && UUID.matcher(s).matches();
    }

    public static boolean isInteger(String s) {
        return s != null && INT.matcher(s).matches();
    }

    public static boolean isNumber(String s) {
        return s != null && NUM.matcher(s).matches();
    }

    public static boolean isHexId(String s) {
        return s != null && HEX.matcher(s).matches();
    }

    public static boolean isEmail(String s) {
        return s != null && EMAIL.matcher(s).matches();
    }

    public static boolean isDate(String s) {
        return s != null && DATE.matcher(s).matches();
    }

    public static boolean isBoolean(String s) {
        return "true".equalsIgnoreCase(s) || "false".equalsIgnoreCase(s);
    }

    /** Infers a primitive OpenAPI type for an observed string value. */
    public static String inferType(String v) {
        if (v == null) return "string";
        if (isInteger(v)) return "integer";
        if (isNumber(v)) return "number";
        if (isBoolean(v)) return "boolean";
        return "string";
    }

    /** Infers an OpenAPI string format for an observed value, or null. */
    public static String inferFormat(String v) {
        if (isUuid(v)) return "uuid";
        if (isEmail(v)) return "email";
        if (isDate(v)) return v.length() > 10 ? "date-time" : "date";
        return null;
    }

    public static String truncate(String s, int max) {
        if (s == null || s.length() <= max) return s;
        return s.substring(0, max) + "\n…[truncated " + (s.length() - max) + " chars]";
    }

    public static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    public static String nz(String s) {
        return s == null ? "" : s;
    }

    /** Converts "user-accounts" / "user_accounts" to "userAccounts". */
    public static String camel(String s) {
        StringBuilder sb = new StringBuilder();
        boolean up = false;
        for (char c : s.toCharArray()) {
            if (c == '-' || c == '_' || c == '.' || c == ' ') {
                up = sb.length() > 0;
                continue;
            }
            if (!Character.isLetterOrDigit(c)) continue;
            sb.append(up ? Character.toUpperCase(c) : (sb.length() == 0 ? Character.toLowerCase(c) : c));
            up = false;
        }
        return sb.toString();
    }

    /** Very small English singularizer for path-segment names. */
    public static String singular(String s) {
        String l = s.toLowerCase();
        if (l.endsWith("ies") && s.length() > 3) return s.substring(0, s.length() - 3) + "y";
        if (l.endsWith("sses") || l.endsWith("xes") || l.endsWith("ches") || l.endsWith("shes"))
            return s.substring(0, s.length() - 2);
        if (l.endsWith("s") && !l.endsWith("ss") && !l.endsWith("us") && s.length() > 1)
            return s.substring(0, s.length() - 1);
        return s;
    }
}
