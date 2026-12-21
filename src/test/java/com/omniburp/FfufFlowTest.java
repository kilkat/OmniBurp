package com.omniburp;

import com.omniburp.collect.ObservedExchange;
import com.omniburp.fuzz.FuzzEngine;
import com.omniburp.fuzz.FuzzJob;
import com.omniburp.fuzz.FuzzRequest;
import com.omniburp.model.Endpoint;
import com.omniburp.net.HttpSender;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.net.RawResponse;
import com.omniburp.settings.SettingsStore;
import com.omniburp.tools.Procs;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** ffuf integration: output decoding, and a real ffuf run through a local forward proxy (skipped if ffuf can't run). */
class FfufFlowTest {

    @Test
    void decodesFfufInputValues() {
        Set<String> payloads = Set.of("1", "1002", "admin", "abcd");
        assertEquals("1002", FuzzEngine.decodeInput("1002", payloads));
        assertEquals("admin", FuzzEngine.decodeInput(Base64.getEncoder().encodeToString("admin".getBytes()), payloads));
        // "abcd" is valid base64 but is itself a payload, so it is kept verbatim
        assertEquals("abcd", FuzzEngine.decodeInput("abcd", payloads));
    }

    @Test
    void runsFfufThroughProxyAgainstLocalTarget() throws Exception {
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        OmniBurpCore core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> { });
        Optional<Path> ffuf = core.toolchain.ffuf();
        assumeTrue(ffuf.isPresent(), "ffuf not installed");
        assumeTrue(Procs.run(List.of(ffuf.get().toString(), "-V"), null, 15).exit() == 0, "ffuf present but cannot run here");

        try (TestTarget target = new TestTarget(); TestProxy proxy = new TestProxy()) {
            core.settings.update(Json.tree("{\"proxyEnabled\":true,\"proxyHost\":\"127.0.0.1\",\"proxyPort\":" + proxy.port() + ",\"threads\":5}"));
            ObservedExchange ex = ObservedExchange.of("GET", target.base() + "/api/items?id=1", 0, null)
                    .header("Cookie", "session=alice").header("Accept", "application/json");
            RawResponse r = new JdkHttpSender().send(new HttpSender.Target("127.0.0.1", target.port(), false), ex.rawRequest());
            ex.status = r.status;
            ex.responseBody = r.body;
            ex.responseHeaders = r.headers;
            core.repo.record(ex);
            Endpoint ep = core.repo.endpoints().get(0);

            FuzzRequest req = new FuzzRequest();
            req.endpointIds = List.of(ep.id);
            req.points = List.of("QUERY:id");
            req.payload.type = "EXPRESSION";
            req.payload.expression = "range(0,10)";
            req.rules.matchRegex = "\"email\"";
            FuzzJob job = core.fuzz.submit(req).get(0);
            for (int i = 0; i < 300 && !job.finished(); i++) Thread.sleep(100);

            assertEquals("done", job.status, job.error + " " + job.warnings + " " + job.stderrTail);
            assertEquals(11, job.results.size(), "every response is returned (-mc all)");
            assertEquals(5, job.matched, "ids 1..5 contain an email");
            assertEquals(5, (int) job.statusCounts.get("200"));
            assertEquals(6, (int) job.statusCounts.get("404"));
            assertTrue(proxy.requests.get() >= 11, "ffuf traffic went through the proxy (-x): " + proxy.requests.get());
            assertTrue(job.commands.get(0).contains("-x"));
            var detail = core.fuzz.detail(job.id, job.results.stream().filter(x -> x.matched).findFirst().orElseThrow().idx);
            assertTrue(detail.path("response").asText().contains("email"), detail.toString());
            // Go canonicalises header names (X-Omniburp-Tool); the collector matches case-insensitively
            assertTrue(detail.path("request").asText().toLowerCase().contains("x-omniburp-tool: ffuf"), "tool marker keeps fuzz traffic out of the collector");
            ObservedExchange echo = ObservedExchange.of("GET", target.base() + "/api/items?id=2", 200, "{}").header("X-Omniburp-Tool", "ffuf");
            assertTrue(!core.repo.record(echo), "fuzz traffic replayed through Burp is not collected");
        } finally {
            core.stop();
        }
    }
}
