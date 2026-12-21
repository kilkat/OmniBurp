package com.omniburp.decode;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.jwt.Jwt;
import com.omniburp.util.Json;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * "Smart decode": repeatedly applies whichever decoding makes the data more readable (URL, HTML
 * entities, unicode escapes, hex, Base64, Base32, gzip / zlib, JWT) until nothing applies, recording
 * every step. Similar to Burp's Smart decode, but it follows nested layers automatically.
 */
public final class MagicDecoder {
    public static final int MAX_DEPTH = 10;
    private static final int MAX_INPUT = 1_000_000;
    private static final Pattern PCT = Pattern.compile("%[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}");
    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9+/_-]{8,}={0,2}");
    private static final Pattern HEX = Pattern.compile("(?i)(0x)?(?:[0-9a-f]{2}){4,}|(?:\\\\x[0-9a-f]{2}){4,}|(?:[0-9a-f]{2}[ :]){3,}[0-9a-f]{2}");
    private static final Pattern B32 = Pattern.compile("[A-Z2-7]{16,}=*");

    /** One applied decoding. */
    public record Step(String codec, String output, boolean binary, int bytes) {}

    /** The full decoding chain. */
    public record Result(String input, List<Step> steps, String output, boolean binary, List<String> hints) {
        public boolean decoded() {
            return !steps.isEmpty();
        }

        public String chain() {
            return String.join(" → ", steps.stream().map(Step::codec).toList());
        }

        public ObjectNode toJson() {
            ObjectNode o = Json.obj();
            o.put("input", input.length() > 20000 ? input.substring(0, 20000) : input);
            ArrayNode a = o.putArray("steps");
            for (Step s : steps) {
                a.addObject().put("codec", s.codec()).put("output", s.output()).put("binary", s.binary()).put("bytes", s.bytes());
            }
            o.put("chain", chain());
            o.put("output", output);
            o.put("binary", binary);
            o.set("hints", Json.valueToTree(hints));
            return o;
        }
    }

    private MagicDecoder() {}

    public static Result decode(String input) {
        return decode(input, MAX_DEPTH);
    }

    public static Result decode(String input, int maxDepth) {
        String in = input == null ? "" : input.length() > MAX_INPUT ? input.substring(0, MAX_INPUT) : input;
        List<Step> steps = new ArrayList<>();
        byte[] cur = Codecs.utf8(in);
        boolean binary = false;
        for (int depth = 0; depth < maxDepth; depth++) {
            Candidate c = next(cur, binary);
            if (c == null) break;
            cur = c.bytes;
            binary = c.binary;
            steps.add(new Step(c.codec, view(cur, binary, c.text), binary, cur.length));
            if (c.terminal) break;
        }
        List<String> hints = hints(cur);
        String out = steps.isEmpty() ? in : steps.get(steps.size() - 1).output();
        return new Result(in, steps, out, binary, hints);
    }

    private record Candidate(String codec, byte[] bytes, boolean binary, String text, boolean terminal) {}

    private static Candidate next(byte[] cur, boolean binary) {
        if (binary) {
            if (Codecs.isGzip(cur)) {
                try {
                    return bin("gzip", Codecs.gunzip(cur));
                } catch (Exception ignored) {
                    return null;
                }
            }
            if (Codecs.isZlib(cur)) {
                try {
                    return bin("zlib", Codecs.inflate(cur, false));
                } catch (Exception ignored) {
                    return null;
                }
            }
            return null;
        }
        String s = Codecs.str(cur);
        String t = s.trim();
        if (t.isEmpty()) return null;

        if (Jwt.TOKEN_EXACT.matcher(t).matches()) {
            try {
                Jwt.Parts p = Jwt.parse(t);
                String text = "// header\n" + Json.pretty(p.header()) + "\n// payload\n" + Json.pretty(p.payload())
                        + "\n// signature (" + p.signatureB64().length() + " chars, base64url)\n" + p.signatureB64();
                return new Candidate("jwt", Codecs.utf8(text), false, text, true);
            } catch (RuntimeException ignored) {
                // not a well-formed token
            }
        }
        if (PCT.matcher(t).find()) {
            String u = t.contains("%u") ? Codecs.unicodeUnescape(t) : t;
            // '+' stays literal: in nested payloads it is far more often Base64 than an encoded space
            byte[] b = Codecs.percentDecode(u, false);
            if (b == null && !u.equals(t)) b = Codecs.utf8(u);
            if (b != null && !java.util.Arrays.equals(b, Codecs.utf8(t))) return textOrBin("url", b);
        }
        if (Codecs.hasHtmlEntity(t)) {
            String h = Codecs.htmlDecode(t);
            if (!h.equals(t)) return new Candidate("html", Codecs.utf8(h), false, h, false);
        }
        if (Codecs.hasUnicodeEscape(t)) {
            String u = Codecs.unicodeUnescape(t);
            if (!u.equals(t)) return new Candidate("unicode-escape", Codecs.utf8(u), false, u, false);
        }
        if (HEX.matcher(t).matches() && !t.matches("\\d+")) {
            byte[] b = Codecs.hexDecode(t);
            if (b != null && interesting(b)) return textOrBin("hex", b);
        }
        if (B64.matcher(t).matches() && !t.matches("\\d+") && !t.matches("[a-z]+") && !t.matches("[A-Z]+")) {
            byte[] b = Codecs.base64Decode(t);
            if (b != null && b.length >= 4 && interesting(b)) return textOrBin(Codecs.isUrlSafeBase64(t) ? "base64url" : "base64", b);
        }
        if (B32.matcher(t).matches() && t.replaceAll("=+$", "").length() % 8 == 0) {
            byte[] b = Codecs.base32Decode(t);
            if (b != null && Codecs.readable(b)) return textOrBin("base32", b);
        }
        return null;
    }

    /** Readable text, or a known binary container (compressed / serialized / common file signature). */
    private static boolean interesting(byte[] b) {
        if (Codecs.readable(b)) return true;
        if (Codecs.isGzip(b) || Codecs.isZlib(b)) return true;
        return SerializedFormats.detectBytes(b, "") != null || fileType(b) != null;
    }

    private static Candidate textOrBin(String codec, byte[] b) {
        if (Codecs.readable(b)) return new Candidate(codec, b, false, Codecs.str(b), false);
        return bin(codec, b);
    }

    private static Candidate bin(String codec, byte[] b) {
        if (Codecs.readable(b)) return new Candidate(codec, b, false, Codecs.str(b), false);
        return new Candidate(codec, b, true, null, false);
    }

    private static String view(byte[] b, boolean binary, String text) {
        if (!binary) return text != null ? text : Codecs.str(b);
        return Codecs.hexdump(b, 1024);
    }

    private static List<String> hints(byte[] b) {
        List<String> h = new ArrayList<>();
        SerializedFormats.Detection d = SerializedFormats.detectBytes(b, "");
        if (d == null && Codecs.isValidUtf8(b)) d = SerializedFormats.detect(Codecs.str(b));
        if (d != null) h.add(d.format() + " — possible deserialization sink");
        String ft = fileType(b);
        if (ft != null) h.add(ft);
        if (Codecs.isValidUtf8(b)) {
            String s = Codecs.str(b).trim();
            JsonNode j = s.startsWith("{") || s.startsWith("[") ? Json.tryTree(s) : null;
            if (j != null) h.add("JSON");
            else if (s.startsWith("<") && s.endsWith(">")) h.add("XML / HTML");
            if (Jwt.TOKEN.matcher(s).find() && !s.startsWith("// header")) h.add("contains a JWT");
            if (s.matches("(?is)^(https?|ftp|file|gopher|data|javascript)://.*|^javascript:.*")) h.add("URL");
        }
        return h;
    }

    private static String fileType(byte[] b) {
        if (b.length < 4) return null;
        int a = b[0] & 0xff;
        int c = b[1] & 0xff;
        if (a == 0x89 && c == 'P' && b[2] == 'N' && b[3] == 'G') return "PNG image";
        if (a == 0xff && c == 0xd8) return "JPEG image";
        if (a == 'G' && c == 'I' && b[2] == 'F') return "GIF image";
        if (a == '%' && c == 'P' && b[2] == 'D' && b[3] == 'F') return "PDF document";
        if (a == 'P' && c == 'K' && b[2] == 3 && b[3] == 4) return "ZIP archive (or JAR / DOCX)";
        return null;
    }
}
