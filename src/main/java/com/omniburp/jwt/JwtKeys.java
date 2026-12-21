package com.omniburp.jwt;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.util.Json;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/** PEM key parsing (PKCS#8, PKCS#1, SPKI, X.509 certificates), key generation and JWK export. */
public final class JwtKeys {
    private static final byte[] RSA_ALG_ID = {0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};

    private JwtKeys() {}

    public static PrivateKey privateKey(String pem) throws Exception {
        String type = pemType(pem);
        byte[] der = pemBody(pem);
        if ("RSA PRIVATE KEY".equals(type)) {
            // PKCS#1 → PKCS#8: SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING { pkcs1 } }
            der = seq(concat(new byte[]{0x02, 0x01, 0x00}, RSA_ALG_ID, tlv(0x04, der)));
        } else if ("EC PRIVATE KEY".equals(type)) {
            throw new IllegalArgumentException("SEC1 EC keys are not supported — convert with: openssl pkcs8 -topk8 -nocrypt -in key.pem");
        } else if (type != null && type.contains("ENCRYPTED")) {
            throw new IllegalArgumentException("Encrypted private keys are not supported");
        }
        for (String alg : new String[]{"RSA", "EC", "RSASSA-PSS"}) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (Exception ignored) {
                // try the next algorithm
            }
        }
        throw new IllegalArgumentException("Unrecognised private key (expected PEM PKCS#8 or PKCS#1 RSA)");
    }

    public static PublicKey publicKey(String pem) throws Exception {
        String type = pemType(pem);
        if (type == null) throw new IllegalArgumentException("Expected a PEM public key or certificate");
        byte[] der = pemBody(pem);
        if (type.equals("CERTIFICATE")) {
            return CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der)).getPublicKey();
        }
        if (type.equals("RSA PUBLIC KEY")) {
            // PKCS#1 → SubjectPublicKeyInfo
            der = seq(concat(RSA_ALG_ID, tlv(0x03, concat(new byte[]{0x00}, der))));
        }
        for (String alg : new String[]{"RSA", "EC"}) {
            try {
                return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(der));
            } catch (Exception ignored) {
                // try the next algorithm
            }
        }
        throw new IllegalArgumentException("Unrecognised public key");
    }

    /** Generates an RSA-2048 or EC P-256 key pair: PEMs plus the public JWK. */
    public static ObjectNode generate(String type) throws Exception {
        boolean ec = "ec".equalsIgnoreCase(type);
        KeyPairGenerator g = KeyPairGenerator.getInstance(ec ? "EC" : "RSA");
        if (ec) g.initialize(new ECGenParameterSpec("secp256r1"));
        else g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        ObjectNode o = Json.obj();
        o.put("type", ec ? "EC P-256" : "RSA 2048");
        o.put("alg", ec ? "ES256" : "RS256");
        o.put("privatePem", pem("PRIVATE KEY", kp.getPrivate().getEncoded()));
        o.put("publicPem", pem("PUBLIC KEY", kp.getPublic().getEncoded()));
        o.set("jwk", jwk(kp.getPublic(), "omniburp"));
        return o;
    }

    public static ObjectNode jwk(PublicKey k, String kid) {
        ObjectNode j = Json.obj();
        if (k instanceof RSAPublicKey r) {
            j.put("kty", "RSA");
            j.put("e", Jwt.b64(unsigned(r.getPublicExponent())));
            j.put("n", Jwt.b64(unsigned(r.getModulus())));
        } else if (k instanceof ECPublicKey e) {
            int len = (e.getParams().getCurve().getField().getFieldSize() + 7) / 8;
            j.put("kty", "EC");
            j.put("crv", len == 32 ? "P-256" : len == 48 ? "P-384" : "P-521");
            j.put("x", Jwt.b64(fixed(e.getW().getAffineX(), len)));
            j.put("y", Jwt.b64(fixed(e.getW().getAffineY(), len)));
        }
        if (kid != null) j.put("kid", kid);
        return j;
    }

    public static String pem(String type, byte[] der) {
        String b = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + b + "\n-----END " + type + "-----\n";
    }

    static String pemType(String pem) {
        if (pem == null) return null;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----").matcher(pem);
        return m.find() ? m.group(1).trim() : null;
    }

    static byte[] pemBody(String pem) {
        String b = pem.replaceAll("-----(BEGIN|END) [A-Z0-9 ]+-----", "").replaceAll("\\s+", "");
        return Base64.getDecoder().decode(b);
    }

    private static byte[] unsigned(BigInteger v) {
        byte[] b = v.toByteArray();
        return b.length > 1 && b[0] == 0 ? Arrays.copyOfRange(b, 1, b.length) : b;
    }

    private static byte[] fixed(BigInteger v, int len) {
        byte[] b = unsigned(v);
        if (b.length == len) return b;
        byte[] out = new byte[len];
        System.arraycopy(b, Math.max(0, b.length - len), out, Math.max(0, len - b.length), Math.min(len, b.length));
        return out;
    }

    private static byte[] seq(byte[] content) {
        return tlv(0x30, content);
    }

    private static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        int len = content.length;
        if (len < 0x80) {
            o.write(len);
        } else {
            byte[] l = BigInteger.valueOf(len).toByteArray();
            if (l[0] == 0) l = Arrays.copyOfRange(l, 1, l.length);
            o.write(0x80 | l.length);
            o.writeBytes(l);
        }
        o.writeBytes(content);
        return o.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.writeBytes(p);
        return o.toByteArray();
    }
}
