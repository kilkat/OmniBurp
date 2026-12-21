package com.omniburp.jwt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.decode.Codecs;
import com.omniburp.util.Json;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Iterator;
import java.util.Locale;
import java.util.regex.Pattern;

/** JSON Web Token parsing, signing (HS / RS / PS / ES / none), verification and secret cracking. */
public final class Jwt {
    /** A JWT anywhere in a string. */
    public static final Pattern TOKEN = Pattern.compile("eyJ[A-Za-z0-9_-]{4,}\\.eyJ[A-Za-z0-9_-]{2,}\\.[A-Za-z0-9_-]*");
    /** A string that is exactly one JWT. */
    public static final Pattern TOKEN_EXACT = Pattern.compile("^" + TOKEN.pattern() + "$");

    /** The three parts of a token, decoded. */
    public record Parts(String token, String headerB64, String payloadB64, String signatureB64, ObjectNode header, JsonNode payload) {
        public String alg() {
            return header.path("alg").asText("");
        }

        public String signingInput() {
            return headerB64 + "." + payloadB64;
        }
    }

    private Jwt() {}

    public static Parts parse(String token) {
        String t = token == null ? "" : token.trim();
        if (t.regionMatches(true, 0, "Bearer ", 0, 7)) t = t.substring(7).trim();
        String[] p = t.split("\\.", -1);
        if (p.length != 3) throw new IllegalArgumentException("A JWT has three dot-separated parts");
        byte[] h = Codecs.base64Decode(p[0]);
        byte[] b = Codecs.base64Decode(p[1]);
        if (h == null || b == null) throw new IllegalArgumentException("Header or payload is not base64url");
        JsonNode header = Json.tryTree(Codecs.str(h));
        if (!(header instanceof ObjectNode ho)) throw new IllegalArgumentException("Header is not a JSON object");
        JsonNode payload = Json.tryTree(Codecs.str(b));
        if (payload == null) payload = Json.MAPPER.getNodeFactory().textNode(Codecs.str(b));
        return new Parts(t, p[0], p[1], p[2], ho, payload);
    }

    /** Human-oriented view: header, payload, claim times and security observations. */
    public static ObjectNode view(String token) {
        Parts p = parse(token);
        ObjectNode o = Json.obj();
        o.put("token", p.token());
        o.set("header", p.header());
        o.set("payload", p.payload());
        o.put("signature", p.signatureB64());
        o.put("alg", p.alg());
        long now = Instant.now().getEpochSecond();
        ObjectNode times = o.putObject("times");
        ArrayNode warn = o.putArray("warnings");
        for (String claim : new String[]{"iat", "nbf", "exp"}) {
            JsonNode v = p.payload().path(claim);
            if (v.isNumber()) times.put(claim, Instant.ofEpochSecond(v.asLong()).toString());
        }
        JsonNode exp = p.payload().path("exp");
        if (exp.isNumber()) {
            long left = exp.asLong() - now;
            o.put("expired", left < 0);
            o.put("expiresIn", left);
            if (left < 0) warn.add("Token expired " + Instant.ofEpochSecond(exp.asLong()));
        } else if (p.payload().isObject()) {
            warn.add("No exp claim — the token never expires");
        }
        String alg = p.alg().toLowerCase(Locale.ROOT);
        if (alg.equals("none")) warn.add("alg is none — the token is unsigned");
        if (p.signatureB64().isEmpty()) warn.add("Empty signature");
        if (p.header().has("jku") || p.header().has("x5u")) warn.add("Header references a remote key (jku / x5u) — test for key injection");
        if (p.header().has("jwk")) warn.add("Header embeds its own key (jwk) — test for embedded-key acceptance");
        if (p.header().has("kid")) warn.add("kid header present — test for path traversal / SQL injection in key lookup");
        if (p.payload().isObject()) {
            Iterator<String> it = p.payload().fieldNames();
            while (it.hasNext()) {
                String f = it.next().toLowerCase(Locale.ROOT);
                if (f.contains("pass") || f.contains("secret") || f.equals("ssn") || f.contains("card")) warn.add("Payload carries a sensitive-looking claim: " + f);
            }
        }
        return o;
    }

    // ------------------------------------------------------------------ signing

    /**
     * Encodes and signs. {@code key} is the HMAC secret (text, or Base64 when {@code secretBase64}) for HS*,
     * a PEM private key for RS / PS / ES, and ignored for none. The header's alg is set to {@code alg}.
     */
    public static String sign(JsonNode header, JsonNode payload, String alg, String key, boolean secretBase64) throws Exception {
        ObjectNode h = header instanceof ObjectNode ho ? ho.deepCopy() : Json.obj();
        String a = alg == null || alg.isBlank() ? h.path("alg").asText("HS256") : alg;
        h.put("alg", a);
        String input = b64(Json.write(h)) + "." + b64(Json.write(payload));
        return input + "." + signature(a, input, key, secretBase64);
    }

    /** Re-encodes header and payload exactly as given (no re-serialisation of the JSON text). */
    public static String signRaw(String headerJson, String payloadJson, String key, boolean secretBase64) throws Exception {
        JsonNode h = Json.tryTree(headerJson);
        if (!(h instanceof ObjectNode)) throw new IllegalArgumentException("Header must be a JSON object");
        String input = b64(headerJson) + "." + b64(payloadJson);
        return input + "." + signature(h.path("alg").asText("HS256"), input, key, secretBase64);
    }

    static String signature(String alg, String input, String key, boolean secretBase64) throws Exception {
        String a = alg.toUpperCase(Locale.ROOT);
        byte[] data = input.getBytes(StandardCharsets.US_ASCII);
        if (a.equals("NONE")) return "";
        if (a.startsWith("HS")) return b64(hmac(a, secretBytes(key, secretBase64), data));
        if (key == null || key.isBlank()) throw new IllegalArgumentException(alg + " needs a PEM private key");
        PrivateKey pk = JwtKeys.privateKey(key);
        Signature s = signer(a, pk instanceof ECKey);
        s.initSign(pk);
        s.update(data);
        return b64(s.sign());
    }

    public static byte[] hmac(String alg, byte[] key, byte[] data) throws Exception {
        String m = switch (alg.toUpperCase(Locale.ROOT)) {
            case "HS256" -> "HmacSHA256";
            case "HS384" -> "HmacSHA384";
            case "HS512" -> "HmacSHA512";
            default -> throw new IllegalArgumentException("Unsupported HMAC algorithm " + alg);
        };
        Mac mac = Mac.getInstance(m);
        // the JCA rejects empty keys; HMAC zero-pads keys to the block size, so {0x00} is equivalent
        mac.init(new SecretKeySpec(key.length == 0 ? new byte[1] : key, m));
        return mac.doFinal(data);
    }

    private static byte[] secretBytes(String key, boolean base64) {
        if (key == null) return new byte[0];
        if (base64) {
            byte[] b = Codecs.base64Decode(key);
            if (b == null) throw new IllegalArgumentException("Secret is not valid Base64");
            return b;
        }
        return key.getBytes(StandardCharsets.UTF_8);
    }

    private static Signature signer(String alg, boolean ec) throws Exception {
        String bits = alg.substring(2);
        return switch (alg.substring(0, 2)) {
            case "RS" -> Signature.getInstance("SHA" + bits + "withRSA");
            case "ES" -> Signature.getInstance("SHA" + bits + "withECDSAinP1363Format");
            case "PS" -> {
                Signature s = Signature.getInstance("RSASSA-PSS");
                int len = Integer.parseInt(bits) / 8;
                s.setParameter(new PSSParameterSpec("SHA-" + bits, "MGF1", new MGF1ParameterSpec("SHA-" + bits), len, 1));
                yield s;
            }
            default -> throw new IllegalArgumentException("Unsupported algorithm " + alg);
        };
    }

    // ------------------------------------------------------------------ verification / cracking

    /** Verifies with an HMAC secret or a PEM public key / certificate. */
    public static boolean verify(String token, String key, boolean secretBase64) throws Exception {
        Parts p = parse(token);
        String a = p.alg().toUpperCase(Locale.ROOT);
        byte[] data = p.signingInput().getBytes(StandardCharsets.US_ASCII);
        byte[] sig = Codecs.base64Decode(p.signatureB64());
        if (a.equals("NONE")) return p.signatureB64().isEmpty();
        if (sig == null) return false;
        if (a.startsWith("HS")) return MessageDigest.isEqual(hmac(a, secretBytes(key, secretBase64), data), sig);
        PublicKey pub = JwtKeys.publicKey(key);
        Signature s = signer(a, pub instanceof ECKey);
        s.initVerify(pub);
        s.update(data);
        try {
            return s.verify(sig);
        } catch (java.security.SignatureException e) {
            return false;
        }
    }

    /** Tries each candidate secret against an HS* token. Returns the secret or null. */
    public static String crack(String token, Iterable<String> words, int max) throws Exception {
        Parts p = parse(token);
        String a = p.alg().toUpperCase(Locale.ROOT);
        if (!a.startsWith("HS")) throw new IllegalArgumentException("Only HS256 / HS384 / HS512 tokens can be cracked (alg is " + p.alg() + ")");
        byte[] sig = Codecs.base64Decode(p.signatureB64());
        if (sig == null || sig.length == 0) throw new IllegalArgumentException("Token has no signature");
        byte[] data = p.signingInput().getBytes(StandardCharsets.US_ASCII);
        String m = "Hmac" + switch (a) {
            case "HS384" -> "SHA384";
            case "HS512" -> "SHA512";
            default -> "SHA256";
        };
        Mac mac = Mac.getInstance(m);
        int n = 0;
        for (String w : words) {
            if (w == null || w.isEmpty() || ++n > max) {
                if (n > max) break;
                continue;
            }
            mac.init(new SecretKeySpec(w.getBytes(StandardCharsets.UTF_8), m));
            if (MessageDigest.isEqual(mac.doFinal(data), sig)) return w;
        }
        return null;
    }

    public static String b64(String s) {
        return b64(s.getBytes(StandardCharsets.UTF_8));
    }

    public static String b64(byte[] b) {
        return Codecs.base64Encode(b, true);
    }

    /** Where a token sits in a raw request: header:Name, cookie:name, query or body. */
    public static String locate(String raw, String token) {
        for (String line : raw.split("\r?\n")) {
            if (line.contains(token)) {
                int c = line.indexOf(':');
                if (line.matches("^[A-Za-z0-9-]+:.*") && c > 0) {
                    String name = line.substring(0, c);
                    if (name.equalsIgnoreCase("Cookie")) {
                        for (String part : line.substring(c + 1).split(";")) {
                            if (part.contains(token)) return "cookie:" + part.trim().split("=", 2)[0];
                        }
                    }
                    return "header:" + name;
                }
                if (line.matches("^[A-Z]+ \\S+ HTTP/.*")) return "query";
                return "body";
            }
        }
        return "request";
    }
}
