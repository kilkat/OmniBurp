package com.omniburp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.utilities.CompressionType;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/** Turns message bodies into text: undoes Content-Encoding (gzip, deflate, brotli) and honours the charset. */
final class Bodies {
    static final int MAX_BODY = 2 * 1024 * 1024;
    private static final int MAX_DECODED = 8 * 1024 * 1024;
    private static final Pattern CHARSET = Pattern.compile("(?i)charset=\"?([\\w.:-]+)");

    private Bodies() {}

    static String response(MontoyaApi api, HttpResponse resp) {
        String ct = String.valueOf(resp.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        byte[] body = resp.body().getBytes();
        if (body.length == 0 || body.length > MAX_BODY) return "";
        String enc = String.valueOf(resp.headerValue("Content-Encoding")).toLowerCase(Locale.ROOT);
        return text(decode(api, body, enc), ct);
    }

    static boolean binaryType(HttpResponse resp) {
        String ct = String.valueOf(resp.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        return ct.startsWith("image/") && !ct.contains("svg") || ct.startsWith("video/") || ct.startsWith("audio/") || ct.startsWith("font/")
                || ct.contains("octet-stream") || ct.contains("zip") || ct.contains("pdf");
    }

    /** Returns the body unchanged when the declared encoding does not match its bytes (already decoded, or a wrong header). */
    static byte[] decode(MontoyaApi api, byte[] body, String encoding) {
        try {
            if (encoding.contains("gzip")) return readAll(new GZIPInputStream(new ByteArrayInputStream(body)));
            if (encoding.contains("deflate")) {
                boolean zlib = (body[0] & 0x0f) == 8;
                return readAll(new InflaterInputStream(new ByteArrayInputStream(body), new Inflater(!zlib)));
            }
            if (encoding.contains("br")) {
                return api.utilities().compressionUtils().decompress(ByteArray.byteArray(body), CompressionType.BROTLI).getBytes();
            }
        } catch (Exception | LinkageError e) {
            return body;
        }
        return body;
    }

    static String text(byte[] b, String contentType) {
        Matcher m = CHARSET.matcher(contentType == null ? "" : contentType);
        if (m.find()) {
            try {
                Charset cs = Charset.forName(m.group(1));
                if (!cs.equals(StandardCharsets.UTF_8)) return new String(b, cs);
            } catch (IllegalArgumentException ignored) {
                // unknown charset name
            }
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException e) {
            return new String(b, StandardCharsets.ISO_8859_1);
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try (in) {
            return in.readNBytes(MAX_DECODED);
        }
    }
}
