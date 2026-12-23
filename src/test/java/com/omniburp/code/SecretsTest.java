package com.omniburp.code;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretsTest {
    // made up; put together here so that no scanner takes this file for a leak
    private static final String BEGIN = "-----BEGIN RSA PRIVATE" + " KEY-----", END = "-----END RSA PRIVATE" + " KEY-----", L1 = "MIIEowIBAAKCAQEA0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL", L2 = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4";

    private static void hidden(String s) {
        String m = Secrets.mask(s);
        assertFalse(m.contains(L1.substring(0, 20)) || m.contains(L2.substring(0, 20)), m);
        assertTrue(m.startsWith("before ") && m.contains("characters hidden") && m.contains("after"), m);
    }

    @Test
    void aPrivateKeyIsHiddenWithItsBody() {
        hidden("before " + BEGIN + "\n" + L1 + "\n" + L2 + "\n" + END + "\nafter");
        hidden("before \"" + BEGIN + "\\n" + L1 + "\\n" + L2 + "\\n" + END + "\\n\"; after");
        hidden("before '" + BEGIN + "\\n' +\n  '" + L1 + "\\n' +\n  '" + L2 + "\\n' +\n  '" + END + "'; after");
        String cut = Secrets.mask(BEGIN + "\n" + L1 + "\n" + L2);
        assertFalse(cut.contains(L1.substring(0, 20)) || cut.contains(L2.substring(0, 20)), "also when the end is missing: " + cut);
    }

    @Test
    void codeThatOnlyNamesTheHeaderStaysReadable() {
        String code = "if (pem.startsWith('" + BEGIN + "')) { return importKey(pem, options); }";
        String m = Secrets.mask(code);
        assertTrue(m.endsWith("')) { return importKey(pem, options); }"), m);
        assertEquals("nothing here", Secrets.mask("nothing here"));
    }
}
