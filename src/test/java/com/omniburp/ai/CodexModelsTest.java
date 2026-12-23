package com.omniburp.ai;

import com.omniburp.util.Json;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CodexModelsTest {
    private static List<AiProvider.Model> parse(String models) {
        return CodexProvider.parseModels(Json.tree("{\"models\":[" + models + "]}"));
    }

    private static String model(String id, String access) {
        return "{\"slug\":\"" + id + "\",\"display_name\":\"" + id.toUpperCase() + "\",\"supported_reasoning_levels\":[{\"effort\":\"low\"},{\"effort\":\"max\"},{\"effort\":\"ultra\"}]"
                + (access == null ? "" : ",\"available_access_programs\":" + access) + "}";
    }

    @Test
    void anAccountWithoutDaybreakSeesOnlyWhatItCanUse() {
        List<AiProvider.Model> l = parse(model("a", "{\"cyber\":[\"standard\"],\"daybreak_availability\":\"unavailable_for_model\"}") + "," + model("b", null) + ","
                + model("c", "{\"cyber\":[\"standard\",\"daybreak_blue\"],\"daybreak_availability\":\"unavailable\"}"));
        assertEquals(List.of("a", "b", "c"), l.stream().map(AiProvider.Model::id).toList());
        for (AiProvider.Model m : l) {
            assertFalse(m.restricted());
            assertNull(m.note());
            assertFalse(m.programs().contains("daybreak_blue"));
        }
        assertEquals(List.of("low", "max"), l.get(0).efforts());
    }

    @Test
    void daybreakIsOfferedWhereTheAccountHasItAndSpecialModelsComeLast() {
        List<AiProvider.Model> l = parse(model("only", "{\"cyber\":[\"daybreak_blue\"],\"daybreak_availability\":\"available\"}") + ","
                + model("both", "{\"cyber\":[\"standard\",\"daybreak_blue\"]}") + ",{\"slug\":\"hidden\",\"visibility\":\"hide\"}");
        assertEquals(List.of("both", "only"), l.stream().map(AiProvider.Model::id).toList());
        assertEquals(List.of("standard", "daybreak_blue"), l.get(0).programs());
        assertFalse(l.get(0).restricted());
        assertTrue(l.get(1).restricted());
    }

    @Test
    void accessProblemsAreToldApartFromOtherFailures() {
        CodexProvider c = new CodexProvider();
        assertTrue(c.accessDenied("Reconnecting... 2/5 (unexpected status 403 Forbidden: Daybreak isn't available for this model. Turn off Daybreak or choose another model.)"));
        assertTrue(c.accessDenied("The 'gpt-x' model is not supported when using Codex with a ChatGPT account."));
        assertFalse(c.accessDenied("Model metadata for `gpt-x` not found. Defaulting to fallback metadata; this can degrade performance and cause issues."));
        assertFalse(c.accessDenied("stream disconnected before completion: 500"));
        ClaudeProvider a = new ClaudeProvider();
        assertTrue(a.accessDenied("There's an issue with the selected model (claude-mythos-5-2). It may not exist or you may not have access to it."));
        assertFalse(a.accessDenied("Not logged in · Please run /login"));
        assertFalse(a.models().get(0).restricted());
        assertTrue(a.models().stream().filter(AiProvider.Model::restricted).allMatch(m -> m.id().contains("mythos")));
        assertTrue(a.fallbacks(new AiProvider.Choice("claude-mythos-5-2", "")).stream().noneMatch(x -> x.model().contains("mythos")));
    }

    @Test
    void selectedEndpointsCoverOnlyTheirOwnPaths() {
        assertTrue(AiTools.samePath("/api/users/{userId}", "/api/users/7"));
        assertTrue(AiTools.samePath("/api/admin", "/API/x/..;/admin/%2e/"));
        assertFalse(AiTools.samePath("/api/users/{userId}", "/api/users/7/delete"));
        assertFalse(AiTools.samePath("/api/users/{userId}", "/api/users/../admin"));
        assertFalse(AiTools.samePath("/api/users/{userId}", "/api/users/%2e%2e/admin"));
    }
}
