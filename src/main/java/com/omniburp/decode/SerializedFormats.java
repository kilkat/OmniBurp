package com.omniburp.decode;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Recognises serialized objects (Java, .NET, PHP, Python pickle, Ruby Marshal, node-serialize, YAML tags)
 * in raw, URL-encoded, Base64, hex and gzip-wrapped form, and builds corrupted variants that keep the
 * format's magic header (used to provoke deserialization errors).
 */
public final class SerializedFormats {
    private static final Pattern PHP = Pattern.compile("^(?:[OC]:\\d+:\"[^\"]{1,200}\":\\d+:\\{|a:\\d+:\\{[sibdaON]:)");
    private static final Pattern YAML_TAG = Pattern.compile("!!(?:python/|javax?\\.|java/)|!ruby/(?:object|hash)");

    /** A detected serialized value. */
    public record Detection(String format, String encoding, String language, String preview) {}

    private SerializedFormats() {}

    /** Detects a serialized object in {@code value}, trying the common transport encodings. */
    public static Detection detect(String value) {
        if (value == null) return null;
        String v = value.trim();
        if (v.length() < 4 || v.length() > 200_000) return null;
        Detection d = detectText(v, "raw");
        if (d != null) return d;
        byte[] pct = Codecs.percentDecode(v, false);
        if (pct != null) {
            String u = Codecs.str(pct).trim();
            d = detectText(u, "url");
            if (d != null) return d;
            d = detectEncoded(u, "url+");
            if (d != null) return d;
        }
        return detectEncoded(v, "");
    }

    private static Detection detectEncoded(String v, String prefix) {
        if (v.length() >= 8 && v.matches("[A-Za-z0-9+/_=-]+")) {
            byte[] b = Codecs.base64Decode(v);
            if (b != null) {
                String enc = prefix + (Codecs.isUrlSafeBase64(v) ? "base64url" : "base64");
                Detection d = detectBytes(b, enc);
                if (d != null) return d;
            }
        }
        byte[] h = v.length() >= 8 ? Codecs.hexDecode(v) : null;
        if (h != null) return detectBytes(h, prefix + "hex");
        return null;
    }

    private static Detection detectText(String v, String encoding) {
        if (PHP.matcher(v).find()) return new Detection("PHP serialize()", encoding, "PHP", preview(v));
        if (v.contains("_$$ND_FUNC$$_")) return new Detection("node-serialize function", encoding, "Node.js", preview(v));
        if (YAML_TAG.matcher(v).find()) return new Detection("YAML language tag", encoding, "YAML", preview(v));
        if (v.startsWith("rO0AB")) {
            byte[] b = Codecs.base64Decode(v);
            if (b != null) return detectBytes(b, encoding.equals("raw") ? "base64" : encoding + "+base64");
        }
        return null;
    }

    /** Detects a serialized object from raw bytes (gzip-wrapped payloads are unwrapped once). */
    public static Detection detectBytes(byte[] b, String encoding) {
        if (b == null || b.length < 4) return null;
        int b0 = b[0] & 0xff;
        int b1 = b[1] & 0xff;
        if (b0 == 0xac && b1 == 0xed && (b[2] & 0xff) == 0x00 && (b[3] & 0xff) == 0x05) {
            return new Detection("Java serialized object", encoding, "Java", preview(Codecs.strings(b, 4)));
        }
        if (b0 == 0x00 && b1 == 0x01 && (b[2] & 0xff) == 0x00 && (b[3] & 0xff) == 0x00 && b.length > 8 && (b[4] & 0xff) == 0x00
                && (b[5] & 0xff) == 0xff) {
            return new Detection(".NET BinaryFormatter", encoding, ".NET", preview(Codecs.strings(b, 4)));
        }
        if (b0 == 0xff && b1 == 0x01 && encoding.contains("base64")) {
            return new Detection(".NET ViewState / LosFormatter", encoding, ".NET", preview(Codecs.strings(b, 4)));
        }
        if (b0 == 0x80 && b1 >= 2 && b1 <= 5 && (b[b.length - 1] & 0xff) == '.') {
            return new Detection("Python pickle (protocol " + b1 + ")", encoding, "Python", preview(Codecs.strings(b, 3)));
        }
        if (b0 == 0x04 && b1 == 0x08 && b.length > 3) {
            return new Detection("Ruby Marshal", encoding, "Ruby", preview(Codecs.strings(b, 3)));
        }
        if (Codecs.isGzip(b)) {
            try {
                Detection d = detectBytes(Codecs.gunzip(b), encoding + "+gzip");
                if (d != null) return d;
            } catch (Exception ignored) {
                // not a gzip stream after all
            }
        }
        String text = new String(b, StandardCharsets.ISO_8859_1);
        if (PHP.matcher(text).find()) return new Detection("PHP serialize()", encoding, "PHP", preview(text));
        return null;
    }

    /**
     * Returns {@code original} with its payload replaced by the format's magic header followed by junk,
     * re-encoded the same way, so a server that deserializes it raises a format-specific error.
     */
    public static String corrupt(String original, Detection d) {
        byte[] bad = switch (d.language()) {
            case "Java" -> concat(new byte[]{(byte) 0xac, (byte) 0xed, 0x00, 0x05}, new byte[]{0x00, 0x7a, 0x4f, 0x42, 0x21});
            case "Python" -> concat(new byte[]{(byte) 0x80, 0x04}, "\u0095OB!junk".getBytes(StandardCharsets.ISO_8859_1));
            case "Ruby" -> new byte[]{0x04, 0x08, 0x7b};
            case ".NET" -> concat(Arrays.copyOf(new byte[]{0x00, 0x01, 0x00, 0x00, 0x00, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}, 9), "OB!".getBytes(StandardCharsets.US_ASCII));
            case "PHP" -> "O:9999:\"OmniBurpProbe\":1:{s:1:\"a\";".getBytes(StandardCharsets.US_ASCII);
            case "Node.js" -> "{\"rce\":\"_$$ND_FUNC$$_function(){\"}".getBytes(StandardCharsets.US_ASCII);
            default -> "!!python/object:omniburp.Probe {".getBytes(StandardCharsets.US_ASCII);
        };
        return encode(bad, d.encoding(), original);
    }

    /** Encodes a payload the same way as the detected original value (URL / Base64 / hex / gzip wrapping). */
    public static String reencode(byte[] payload, Detection d, String original) {
        return encode(payload, d.encoding(), original);
    }

    private static String encode(byte[] b, String encoding, String original) {
        String enc = encoding;
        boolean url = enc.startsWith("url");
        enc = enc.replaceFirst("^url\\+?", "");
        if (enc.endsWith("+gzip")) {
            try {
                b = Codecs.gzip(b);
            } catch (Exception ignored) {
                // keep plain
            }
            enc = enc.substring(0, enc.length() - 5);
        }
        String out;
        if (enc.endsWith("base64url")) out = Codecs.base64Encode(b, true);
        else if (enc.endsWith("base64")) out = Codecs.base64Encode(b, false);
        else if (enc.endsWith("hex")) out = original.matches("[0-9A-F]+") ? Codecs.hexEncode(b).toUpperCase() : Codecs.hexEncode(b);
        else out = new String(b, StandardCharsets.ISO_8859_1);
        return url ? Codecs.urlEncode(out) : out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static String preview(String s) {
        String t = s.replaceAll("\\s+", " ").trim();
        return t.length() > 160 ? t.substring(0, 160) + "…" : t;
    }
}
