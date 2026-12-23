package com.omniburp.ai;

import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class AiToolsSummaryTest {
    @Test
    void simultaneousRequestsShowTheirAnswers() {
        assertEquals("10 at once · 8x HTTP 409, 1x HTTP 200, 1x no answer", AiTools.summarise("send_request", Json.tryTree(
                "{\"sent\":10,\"answered\":9,\"groups\":[{\"count\":8,\"status\":409},{\"count\":1,\"status\":200},{\"count\":1,\"status\":0,\"error\":\"timeout\"}]}")));
        assertEquals("HTTP 200 · 59 B · 2 ms", AiTools.summarise("send_request", Json.tryTree("{\"status\":200,\"length\":59,\"ms\":2}")));
    }
}
