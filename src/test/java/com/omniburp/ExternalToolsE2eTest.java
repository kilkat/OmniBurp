package com.omniburp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.lab.ExternalLab;
import com.omniburp.lab.LabCrawler;
import com.omniburp.lab.VulnLab;
import com.omniburp.model.Endpoint;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.scan.ScanJob;
import com.omniburp.settings.SettingsStore;
import com.omniburp.tools.Procs;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Real external tools (nuclei, sqlmap, SSTImap) driven by the Scanner against the local lab, routed through a stand-in for Burp's
 * proxy listener. Each test is skipped when its tool is not installed (Settings → Tools → Install).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ExternalToolsE2eTest {
    private VulnLab java;
    private ExternalLab py;
    private TestProxy proxy;
    private OmniBurpCore core;

    @BeforeAll
    void setUp() throws Exception {
        SettingsStore store = SettingsStore.memory();
        store.save("{\"autoDetectProxy\":false,\"proxyEnabled\":false}");
        core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        java = new VulnLab();
        py = ExternalLab.python(core.toolchain.python()).orElse(null);
        LabCrawler crawler = new LabCrawler(core.repo);
        crawler.crawlJava(java.base());
        if (py != null) crawler.crawlPython(py.base());
        proxy = new TestProxy();
        core.settings.update(Json.tree("{\"proxyEnabled\":true,\"proxyHost\":\"127.0.0.1\",\"proxyPort\":" + proxy.port() + "}"));
    }

    @AfterAll
    void tearDown() {
        core.stop();
        java.close();
        if (py != null) py.close();
        proxy.close();
    }

    private Endpoint ep(String origin, String path) {
        return core.repo.endpoints().stream().filter(e -> e.origin.equals(origin) && e.path.equals(path)).findFirst()
                .orElseThrow(() -> new AssertionError("not collected: " + origin + path));
    }

    private JsonNode run(Endpoint ep, String check, String options, int seconds) throws Exception {
        ObjectNode body = Json.obj();
        body.putArray("endpointIds").add(ep.id);
        body.putArray("checks").add(check);
        body.putObject("options").set(check, Json.tree(options));
        ScanJob job = core.scans.submit(body);
        for (int i = 0; i < seconds * 10; i++) {
            JsonNode j = job.full(null, null, null);
            String st = j.path("status").asText();
            if (!st.equals("running") && !st.equals("queued")) {
                System.out.println("[tools] " + check + " → " + j.path("findings").asInt() + " finding(s); commands " + j.path("commands"));
                for (JsonNode f : j.path("items")) System.out.println("[tools]   " + f.path("severity").asText() + " | " + f.path("title").asText() + " | " + f.path("location").asText());
                assertEquals("done", st, j.path("log").toString());
                assertEquals("done", j.path("checks").get(0).path("status").asText(), j.toString());
                return j;
            }
            Thread.sleep(100);
        }
        job.cancel();
        throw new AssertionError(check + " did not finish in " + seconds + "s");
    }

    @Test
    void nucleiRunsTemplatesThroughTheProxy(@TempDir Path tmp) throws Exception {
        var nuclei = core.toolchain.nuclei();
        assumeTrue(nuclei.isPresent(), "nuclei not installed");
        assumeTrue(Procs.run(List.of(nuclei.get().toString(), "-version"), null, 30).exit() == 0, "nuclei cannot run here");
        Path tpl = tmp.resolve("lab-actuator-env.yaml");
        Files.writeString(tpl, """
                id: lab-actuator-env
                info:
                  name: Lab - Spring Boot actuator env
                  author: omniburp
                  severity: high
                  tags: omniburp-test
                http:
                  - method: GET
                    path:
                      - "{{BaseURL}}/actuator/env"
                    matchers:
                      - type: word
                        words:
                          - "propertySources"
                """);
        int before = proxy.requests.get();
        JsonNode j = run(ep(java.base(), "/api/me"), "nuclei", "{\"templates\":" + Json.write(tpl.toString()) + ",\"rootsOnly\":true}", 180);
        assertTrue(j.path("items").toString().contains("Lab - Spring Boot actuator env"), j.toString());
        assertTrue(proxy.requests.get() > before, "nuclei traffic went through the proxy");
    }

    @Test
    void sqlmapConfirmsTheInjection() throws Exception {
        assumeTrue(core.toolchain.sqlmap().isPresent() && core.toolchain.python().isPresent(), "sqlmap / python not installed");
        int before = proxy.requests.get();
        JsonNode j = run(ep(java.base(), "/api/products"), "sqlmap", "{\"level\":1,\"risk\":1,\"technique\":\"BEU\",\"timeout\":240}", 300);
        String items = j.path("items").toString();
        assertTrue(items.contains("SQL injection confirmed by sqlmap"), j.path("log").toString());
        assertTrue(items.contains("category"), items);
        assertTrue(proxy.requests.get() > before + 5, "sqlmap traffic went through the proxy");
    }

    @Test
    void ysoserialConfirmsTheJavaDeserializationSink() throws Exception {
        assumeTrue(core.toolchain.ysoserial().isPresent() && core.toolchain.java().isPresent(), "ysoserial / java not installed");
        // URLDNS targets loopback: its URL class is rejected by the lab's allow-list filter, so no lookup happens — only the sink is proven.
        JsonNode j = run(ep(java.base(), "/api/preferences"), "ysoserial",
                "{\"gadget\":\"URLDNS\",\"argument\":\"http://127.0.0.1/ob-e2e\",\"onlyUrldns\":true}", 180);
        String items = j.path("items").toString();
        assertTrue(items.contains("Java deserialization sink confirmed with ysoserial gadget"), j.path("log").toString());
        assertTrue(items.contains("URLDNS"), items);
        assertTrue(j.path("commands").toString().contains("ysoserial-all.jar"), j.path("commands").toString());
    }

    @Test
    void sstimapConfirmsJinja2() throws Exception {
        assumeTrue(py != null, "python lab not available");
        assumeTrue(core.toolchain.sstimap().isPresent(), "SSTImap not installed");
        JsonNode j = run(ep(py.base(), "/api/hello"), "sstimap", "{\"level\":1}", 300);
        String items = j.path("items").toString();
        assertTrue(items.contains("SSTI confirmed by SSTImap"), j.path("log").toString());
        assertTrue(items.toLowerCase().contains("jinja2"), items);
    }
}
