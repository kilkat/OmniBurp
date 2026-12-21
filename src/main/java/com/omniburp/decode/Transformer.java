package com.omniburp.decode;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Applies an explicit chain of encode / decode / hash operations (the manual half of the Decoder view). */
public final class Transformer {
    /** Supported operations and their labels, in display order. */
    public static final Map<String, String> OPS = new LinkedHashMap<>();

    static {
        OPS.put("url-decode", "URL decode");
        OPS.put("url-encode", "URL encode");
        OPS.put("url-encode-all", "URL encode (all bytes)");
        OPS.put("base64-decode", "Base64 decode");
        OPS.put("base64-encode", "Base64 encode");
        OPS.put("base64url-encode", "Base64url encode");
        OPS.put("hex-decode", "Hex decode");
        OPS.put("hex-encode", "Hex encode");
        OPS.put("html-decode", "HTML decode");
        OPS.put("html-encode", "HTML encode");
        OPS.put("unicode-unescape", "Unicode unescape");
        OPS.put("unicode-escape", "Unicode escape");
        OPS.put("gzip-decompress", "Gunzip");
        OPS.put("gzip-compress", "Gzip");
        OPS.put("zlib-inflate", "Zlib inflate");
        OPS.put("json-pretty", "JSON pretty print");
        OPS.put("md5", "MD5");
        OPS.put("sha1", "SHA-1");
        OPS.put("sha256", "SHA-256");
    }

    private Transformer() {}

    public static ObjectNode apply(String input, List<String> ops) throws Exception {
        if (ops.size() > 30) throw new IllegalArgumentException("At most 30 operations");
        byte[] cur = Codecs.utf8(input == null ? "" : input);
        ArrayNode steps = Json.arr();
        for (String op : ops) {
            if (!OPS.containsKey(op)) throw new IllegalArgumentException("Unknown operation: " + op);
            cur = step(op, cur);
            boolean bin = !Codecs.readable(cur) && cur.length > 0 && !Codecs.isValidUtf8(cur);
            steps.addObject().put("op", op).put("label", OPS.get(op)).put("binary", bin).put("bytes", cur.length)
                    .put("output", bin ? Codecs.hexdump(cur, 2048) : Codecs.str(cur));
        }
        boolean bin = cur.length > 0 && !Codecs.isValidUtf8(cur);
        ObjectNode o = Json.obj();
        o.set("steps", steps);
        o.put("output", bin ? Codecs.hexdump(cur, 4096) : Codecs.str(cur));
        o.put("binary", bin);
        o.put("base64", Codecs.base64Encode(cur, false));
        return o;
    }

    private static byte[] step(String op, byte[] in) throws Exception {
        String s = Codecs.str(in);
        return switch (op) {
            case "url-decode" -> {
                byte[] b = Codecs.percentDecode(s, true);
                yield b == null ? Codecs.utf8(s.replace('+', ' ')) : b;
            }
            case "url-encode" -> Codecs.utf8(Codecs.urlEncode(in, false));
            case "url-encode-all" -> Codecs.utf8(Codecs.urlEncode(in, true));
            case "base64-decode" -> require(Codecs.base64Decode(s), "Input is not Base64");
            case "base64-encode" -> Codecs.utf8(Codecs.base64Encode(in, false));
            case "base64url-encode" -> Codecs.utf8(Codecs.base64Encode(in, true));
            case "hex-decode" -> require(Codecs.hexDecode(s), "Input is not hex");
            case "hex-encode" -> Codecs.utf8(Codecs.hexEncode(in));
            case "html-decode" -> Codecs.utf8(Codecs.htmlDecode(s));
            case "html-encode" -> Codecs.utf8(Codecs.htmlEncode(s));
            case "unicode-unescape" -> Codecs.utf8(Codecs.unicodeUnescape(s));
            case "unicode-escape" -> Codecs.utf8(Codecs.unicodeEscape(s));
            case "gzip-decompress" -> Codecs.gunzip(in);
            case "gzip-compress" -> Codecs.gzip(in);
            case "zlib-inflate" -> Codecs.inflate(in, !Codecs.isZlib(in));
            case "json-pretty" -> {
                JsonNode n = Json.tryTree(s);
                if (n == null) throw new IllegalArgumentException("Input is not JSON");
                yield Codecs.utf8(Json.pretty(n));
            }
            case "md5" -> Codecs.utf8(Codecs.hexEncode(MessageDigest.getInstance("MD5").digest(in)));
            case "sha1" -> Codecs.utf8(Codecs.hexEncode(MessageDigest.getInstance("SHA-1").digest(in)));
            case "sha256" -> Codecs.utf8(Codecs.hexEncode(MessageDigest.getInstance("SHA-256").digest(in)));
            default -> throw new IllegalArgumentException("Unknown operation: " + op);
        };
    }

    private static byte[] require(byte[] b, String msg) {
        if (b == null) throw new IllegalArgumentException(msg);
        return b;
    }
}
