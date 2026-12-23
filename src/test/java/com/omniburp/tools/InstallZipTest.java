package com.omniburp.tools;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Archives are only unpacked when they match their checksum, and never outside their folder. */
class InstallZipTest {
    private static byte[] zip(String... files) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(b)) {
            for (String f : files) {
                z.putNextEntry(new ZipEntry(f));
                z.write(f.getBytes(StandardCharsets.UTF_8));
            }
        }
        return b.toByteArray();
    }

    private static byte[] sha(byte[] b) throws Exception {
        return (HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b)) + "  codeql.zip\n").getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void downloadsAreVerified(@TempDir Path tmp) throws Exception {
        Path dir = tmp.resolve("tools");
        Map<String, byte[]> served = new ConcurrentHashMap<>();
        HttpServer s = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        s.createContext("/", x -> {
            byte[] b = served.get(x.getRequestURI().getPath());
            x.sendResponseHeaders(b == null ? 404 : 200, b == null ? -1 : b.length);
            if (b != null) x.getResponseBody().write(b);
            x.close();
        });
        s.start();
        try {
            String url = "http://127.0.0.1:" + s.getAddress().getPort() + "/codeql.zip";
            byte[] good = zip("codeql/codeql.exe", "codeql/tools/a.jar");
            served.put("/codeql.zip", good);
            served.put("/codeql.zip.checksum.txt", sha(good));
            ToolJob ok = new ToolJob();
            Toolchain.installZip(ok, url, dir, "codeql");
            assertNull(ok.error);
            assertTrue(Files.isRegularFile(dir.resolve("codeql/tools/a.jar")));

            served.put("/codeql.zip", zip("codeql/codeql.exe", "codeql/evil"));
            ToolJob changed = new ToolJob();
            Toolchain.installZip(changed, url, dir, "codeql");
            assertTrue(changed.error.contains("checksum"), changed.error);
            assertFalse(Files.exists(dir.resolve("codeql/evil")));
            assertTrue(Files.isRegularFile(dir.resolve("codeql/tools/a.jar")), "the working copy stays");

            byte[] slip = zip("codeql/codeql.exe", "../../escaped.txt");
            served.put("/codeql.zip", slip);
            served.put("/codeql.zip.checksum.txt", sha(slip));
            ToolJob bad = new ToolJob();
            Toolchain.installZip(bad, url, dir, "codeql");
            assertEquals("failed", bad.status);
            assertFalse(Files.exists(tmp.resolve("escaped.txt")));
            try (var l = Files.list(dir)) {
                assertEquals(1, l.count(), "no leftovers");
            }
        } finally {
            s.stop(0);
        }
    }
}
