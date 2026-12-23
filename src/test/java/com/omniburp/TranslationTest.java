package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The descriptions of the scanner and the fuzzer come from the server in English; each needs a Korean entry in the dashboard. */
class TranslationTest {
    /** Names of tools and the like, which read the same in Korean. */
    private static final Set<String> SAME = Set.of("sqlmap", "SSTImap", "DBMS");

    private static Set<String> dictionary() throws Exception {
        Set<String> keys = new HashSet<>();
        for (String file : List.of("i18n.js", "i18n-scan.js")) {
            String js;
            try (var in = TranslationTest.class.getResourceAsStream("/web/" + file)) {
                js = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            Matcher m = Pattern.compile("'((?:[^'\\\\\\n]|\\\\.)*+)'\\s*:|\"((?:[^\"\\\\\\n]|\\\\.)*+)\"\\s*:").matcher(js);
            while (m.find()) keys.add((m.group(1) != null ? m.group(1) : m.group(2)).replaceAll("\\\\(.)", "$1"));
        }
        return keys;
    }

    @Test
    void everyDescriptionOfTheScannerAndTheFuzzerIsInKorean() throws Exception {
        OmniBurpCore core = new OmniBurpCore("dev", SettingsStore.memory(), new JdkHttpSender(), List::of, s -> { });
        try {
            String url = core.start(0), base = url.substring(0, url.indexOf("/?"));
            Set<String> texts = new TreeSet<>();
            JsonNode checks = get(core, base, "/api/scan/checks");
            assertTrue(checks.size() >= 15, checks.size() + " checks");
            for (JsonNode c : checks) {
                for (String k : List.of("name", "category", "description")) texts.add(c.path(k).asText());
                for (JsonNode o : c.path("options")) {
                    texts.add(o.path("label").asText());
                    texts.add(o.path("help").asText(""));
                    // a label that only repeats its value is a keyword such as a severity
                    for (JsonNode ch : o.path("choices")) if (!ch.path("label").asText().equals(ch.path("value").asText())) texts.add(ch.path("label").asText());
                }
            }
            for (String path : List.of("/api/fuzz/wordlists", "/api/fuzz/smart/sets")) for (JsonNode s : get(core, base, path)) texts.add(s.path("description").asText());
            texts.removeIf(t -> !t.matches("(?s).*[A-Za-z].*"));   // nothing to translate in "0.5 – 1.0"
            texts.removeAll(SAME);
            assertTrue(texts.size() > 80, texts.size() + " texts");
            texts.removeAll(dictionary());
            assertEquals(Set.of(), texts, "without a Korean entry");
        } finally {
            core.stop();
        }
    }

    private static JsonNode get(OmniBurpCore core, String base, String path) throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + path)).header("X-OmniBurp-Token", core.server.token()).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, r.statusCode(), r.body());
        return Json.MAPPER.readTree(r.body());
    }
}
