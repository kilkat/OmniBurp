package com.omniburp.decode;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/** Byte-level encoders / decoders used by the magic decoder, the transform chain and the checks. */
public final class Codecs {
    private static final int MAX_INFLATE = 8 * 1024 * 1024;
    private static final Pattern HTML_ENTITY = Pattern.compile("&(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});");
    private static final Pattern UNI = Pattern.compile("\\\\u\\{([0-9a-fA-F]{1,6})\\}|\\\\u([0-9a-fA-F]{4})|\\\\x([0-9a-fA-F]{2})|%u([0-9a-fA-F]{4})");
    private static final Map<String, String> ENTITIES = Map.ofEntries(
            Map.entry("amp", "&"), Map.entry("lt", "<"), Map.entry("gt", ">"), Map.entry("quot", "\""),
            Map.entry("apos", "'"), Map.entry("nbsp", "\u00a0"), Map.entry("copy", "\u00a9"), Map.entry("reg", "\u00ae"),
            Map.entry("sol", "/"), Map.entry("colon", ":"), Map.entry("equals", "="), Map.entry("lpar", "("), Map.entry("rpar", ")"));

    private Codecs() {}

    public static byte[] utf8(String s) {
        return s == null ? new byte[0] : s.getBytes(StandardCharsets.UTF_8);
    }

    public static String str(byte[] b) {
        return b == null ? "" : new String(b, StandardCharsets.UTF_8);
    }

    public static boolean isValidUtf8(byte[] b) {
        try {
            StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }

    /** Share of characters that are printable (letters, digits, punctuation, whitespace). 0 for invalid UTF-8. */
    public static double printableRatio(byte[] b) {
        if (b == null || b.length == 0) return 0;
        if (!isValidUtf8(b)) return 0;
        String s = str(b);
        int ok = 0;
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            n++;
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c != 0x7f && !(c >= 0x80 && c < 0xa0) && c != '\ufffd')) ok++;
        }
        return n == 0 ? 0 : (double) ok / n;
    }

    /** Readable text: valid UTF-8, almost entirely printable and containing at least a few letters or digits. */
    public static boolean readable(byte[] b) {
        if (printableRatio(b) < 0.95) return false;
        String s = str(b);
        int alnum = 0;
        for (int i = 0; i < s.length(); i++) if (Character.isLetterOrDigit(s.charAt(i))) alnum++;
        return alnum >= Math.min(3, s.length());
    }

    // ------------------------------------------------------------------ URL

    /** Decodes %XX sequences at byte level. Returns null when the input has no valid escape. */
    public static byte[] percentDecode(String s, boolean plusAsSpace) {
        if (s == null || !s.matches("(?s).*%[0-9a-fA-F]{2}.*")) return null;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] in = utf8(s);
        for (int i = 0; i < in.length; i++) {
            byte c = in[i];
            if (c == '%' && i + 2 < in.length && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0) {
                out.write(hex(in[i + 1]) * 16 + hex(in[i + 2]));
                i += 2;
            } else if (c == '+' && plusAsSpace) {
                out.write(' ');
            } else {
                out.write(c);
            }
        }
        return out.toByteArray();
    }

    public static String urlDecode(String s) {
        byte[] b = percentDecode(s, true);
        return b == null ? (s == null ? "" : s.replace('+', ' ')) : str(b);
    }

    /** Percent-encodes reserved characters (all = every byte). Spaces become %20. */
    public static String urlEncode(byte[] b, boolean all) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            int c = x & 0xff;
            boolean safe = !all && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~');
            if (safe) sb.append((char) c);
            else sb.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16))).append(Character.toUpperCase(Character.forDigit(c & 15, 16)));
        }
        return sb.toString();
    }

    public static String urlEncode(String s) {
        return urlEncode(utf8(s), false);
    }

    private static int hex(byte b) {
        return Character.digit((char) b, 16);
    }

    // ------------------------------------------------------------------ Base64 / Base32 / hex

    /** Tolerant Base64 decoder (standard or URL-safe, padding optional). Returns null when not Base64. */
    public static byte[] base64Decode(String s) {
        if (s == null) return null;
        String t = s.replaceAll("\\s+", "");
        if (t.isEmpty() || !t.matches("[A-Za-z0-9+/_-]+={0,2}")) return null;
        String body = t.replaceAll("=+$", "");
        if (body.length() % 4 == 1) return null;
        body = body.replace('-', '+').replace('_', '/');
        StringBuilder sb = new StringBuilder(body);
        while (sb.length() % 4 != 0) sb.append('=');
        try {
            return Base64.getDecoder().decode(sb.toString());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static boolean isUrlSafeBase64(String s) {
        return s != null && (s.indexOf('-') >= 0 || s.indexOf('_') >= 0) && s.indexOf('+') < 0 && s.indexOf('/') < 0;
    }

    public static String base64Encode(byte[] b, boolean urlSafe) {
        return urlSafe ? Base64.getUrlEncoder().withoutPadding().encodeToString(b) : Base64.getEncoder().encodeToString(b);
    }

    public static byte[] base32Decode(String s) {
        if (s == null) return null;
        String t = s.trim().toUpperCase().replaceAll("=+$", "");
        if (!t.matches("[A-Z2-7]+")) return null;
        String alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : t.toCharArray()) {
            buffer = (buffer << 5) | alpha.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                out.write((buffer >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }

    /** Decodes hex (optionally 0x-prefixed, separated by spaces, colons or \x). Returns null when not hex. */
    public static byte[] hexDecode(String s) {
        if (s == null) return null;
        String t = s.trim().replaceAll("(?i)^0x", "").replace("\\x", "").replaceAll("[\\s:]", "");
        if (t.isEmpty() || t.length() % 2 != 0 || !t.matches("[0-9a-fA-F]+")) return null;
        byte[] out = new byte[t.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(t.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    public static String hexEncode(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        return sb.toString();
    }

    // ------------------------------------------------------------------ HTML / unicode escapes

    public static String htmlDecode(String s) {
        Matcher m = HTML_ENTITY.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String e = m.group(1);
            String rep;
            if (e.startsWith("#x") || e.startsWith("#X")) rep = codePoint(Integer.parseInt(e.substring(2), 16));
            else if (e.startsWith("#")) rep = codePoint(Integer.parseInt(e.substring(1)));
            else rep = ENTITIES.getOrDefault(e.toLowerCase(), m.group());
            m.appendReplacement(sb, Matcher.quoteReplacement(rep));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public static boolean hasHtmlEntity(String s) {
        Matcher m = HTML_ENTITY.matcher(s);
        while (m.find()) {
            String e = m.group(1);
            if (e.startsWith("#") || ENTITIES.containsKey(e.toLowerCase())) return true;
        }
        return false;
    }

    public static String htmlEncode(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    public static boolean hasUnicodeEscape(String s) {
        return UNI.matcher(s).find();
    }

    /** Resolves \\uXXXX, \\u{X}, \\xNN and %uXXXX escapes. */
    public static String unicodeUnescape(String s) {
        Matcher m = UNI.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String g = m.group(1) != null ? m.group(1) : m.group(2) != null ? m.group(2) : m.group(3) != null ? m.group(3) : m.group(4);
            m.appendReplacement(sb, Matcher.quoteReplacement(codePoint(Integer.parseInt(g, 16))));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public static String unicodeEscape(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c >= 0x20 && c < 0x7f && c != '\\') sb.append(c);
            else sb.append(String.format("\\u%04x", (int) c));
        }
        return sb.toString();
    }

    private static String codePoint(int cp) {
        try {
            return new String(Character.toChars(cp));
        } catch (IllegalArgumentException e) {
            return "\ufffd";
        }
    }

    // ------------------------------------------------------------------ compression

    public static boolean isGzip(byte[] b) {
        return b != null && b.length > 3 && (b[0] & 0xff) == 0x1f && (b[1] & 0xff) == 0x8b;
    }

    public static boolean isZlib(byte[] b) {
        if (b == null || b.length < 3) return false;
        int cmf = b[0] & 0xff;
        int flg = b[1] & 0xff;
        return (cmf & 0x0f) == 8 && ((cmf << 8) + flg) % 31 == 0;
    }

    public static byte[] gunzip(byte[] b) throws IOException {
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(b))) {
            return readLimited(in);
        }
    }

    public static byte[] inflate(byte[] b, boolean raw) throws IOException {
        try (InputStream in = new InflaterInputStream(new ByteArrayInputStream(b), new Inflater(raw))) {
            return readLimited(in);
        }
    }

    public static byte[] gzip(byte[] b) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(b);
        }
        return out.toByteArray();
    }

    private static byte[] readLimited(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
            if (out.size() > MAX_INFLATE) throw new IOException("Decompressed data exceeds 8 MiB");
        }
        return out.toByteArray();
    }

    // ------------------------------------------------------------------ binary display

    public static String hexdump(byte[] b, int max) {
        StringBuilder sb = new StringBuilder();
        int n = Math.min(b.length, max);
        for (int off = 0; off < n; off += 16) {
            sb.append(String.format("%08x  ", off));
            StringBuilder ascii = new StringBuilder();
            for (int i = 0; i < 16; i++) {
                if (off + i < n) {
                    int c = b[off + i] & 0xff;
                    sb.append(String.format("%02x ", c));
                    ascii.append(c >= 0x20 && c < 0x7f ? (char) c : '.');
                } else {
                    sb.append("   ");
                }
                if (i == 7) sb.append(' ');
            }
            sb.append(" |").append(ascii).append("|\n");
        }
        if (b.length > n) sb.append("… ").append(b.length - n).append(" more bytes\n");
        return sb.toString();
    }

    /** Printable ASCII runs of at least {@code min} characters (like the strings utility). */
    public static String strings(byte[] b, int min) {
        StringBuilder out = new StringBuilder();
        StringBuilder run = new StringBuilder();
        for (byte x : b) {
            int c = x & 0xff;
            if (c >= 0x20 && c < 0x7f) {
                run.append((char) c);
            } else {
                if (run.length() >= min) out.append(run).append('\n');
                run.setLength(0);
            }
        }
        if (run.length() >= min) out.append(run).append('\n');
        return out.toString();
    }
}
