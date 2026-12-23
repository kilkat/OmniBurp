package com.omniburp.ai;

import com.omniburp.ai.AiProvider.Account;
import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** What a run is charged to, as told by the providers' own programs. */
class BillingTest {
    private static Account claude(String json) {
        return ClaudeProvider.account(Json.tryTree(json));
    }

    @Test
    void claudeRunsOnThePlanUnlessAKeyIsSet() {
        assertEquals(new Account(true, "plan", "max"), claude("{\"loggedIn\":true,\"authMethod\":\"claude.ai\",\"apiProvider\":\"firstParty\",\"subscriptionType\":\"max\"}"));
        assertEquals(new Account(true, "api", null), claude("{\"loggedIn\":true,\"authMethod\":\"api_key\",\"apiProvider\":\"firstParty\",\"apiKeySource\":\"ANTHROPIC_API_KEY\"}"));
        assertEquals(new Account(true, "api", null), claude("{\"loggedIn\":true,\"authMethod\":\"claude.ai\",\"apiKeySource\":\"ANTHROPIC_API_KEY\",\"subscriptionType\":\"max\"}"), "the key wins in headless runs");
        assertEquals(new Account(true, "api", null), claude("{\"loggedIn\":true,\"authMethod\":\"third_party\",\"apiProvider\":\"bedrock\"}"));
        assertEquals(new Account(true, null, null), claude("{\"loggedIn\":true}"), "an older version does not say");
        assertEquals(new Account(false, null, null), claude("{\"loggedIn\":false,\"authMethod\":\"none\"}"));
        assertEquals(new Account(null, null, null), claude("error: unknown command"));
    }

    @Test
    void codexRunsOnThePlanUnlessAKeyIsSet() {
        assertEquals(new Account(true, "plan", "ChatGPT"), CodexProvider.account("Logged in using ChatGPT", false));
        assertEquals(new Account(true, "api", null), CodexProvider.account("Logged in using an API key - sk-***", false));
        assertEquals(new Account(true, "api", null), CodexProvider.account("Logged in using ChatGPT", true));
        assertEquals(new Account(false, null, null), CodexProvider.account("Not logged in", false));
        assertEquals(new Account(null, null, null), CodexProvider.account("", false));
    }
}
