package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.tools.Procs;
import com.omniburp.tools.ToolLocator;
import com.omniburp.util.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/** Claude Code ({@code claude -p}). */
public final class ClaudeProvider implements AiProvider {
    private static final List<String> EFFORTS = List.of("low", "medium", "high", "xhigh", "max");
    private static final Pattern NO_ACCESS = Pattern.compile("(?i)issue with the selected model|may not have access to (it|this model)|"
            + "model\\b.{0,80}(not available|isn't available|does not exist|not found)|not_found_error.{0,60}model");
    private static final Pattern SAFEGUARD = Pattern.compile("(?i)cyber verification|safeguard|usage policy");

    @Override
    public String id() {
        return "claude";
    }

    @Override
    public String name() {
        return "Claude Code";
    }

    /**
     * Every model but Mythos works with any account. The Cyber Verification Program has no ids of its own for them: a verified
     * organisation just gets fewer refusals. Mythos comes with the program.
     */
    @Override
    public List<Model> models() {
        return List.of(
                new Model("claude-opus-5-6", "Opus 5.6", null, false, EFFORTS, List.of()),
                new Model("claude-sonnet-5-6", "Sonnet 5.6", null, false, EFFORTS, List.of()),
                new Model("claude-fable-5-2", "Fable 5.2", null, false, EFFORTS, List.of()),
                new Model("claude-haiku-5-5", "Haiku 5.5", null, false, List.of(), List.of()),
                new Model("claude-mythos-5-2", "Mythos 5.2", "CVP", true, EFFORTS, List.of()));
    }

    @Override
    public boolean accessDenied(String message) {
        return NO_ACCESS.matcher(message).find();
    }

    @Override
    public List<Choice> fallbacks(Choice c) {
        return java.util.stream.Stream.of("claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5").filter(m -> !m.equals(c.model())).map(m -> new Choice(m, "")).toList();
    }

    @Override
    public String safeguardHint(String message) {
        return SAFEGUARD.matcher(message).find() ? "Anthropic's cyber safeguards stopped the model. Narrow the goal, choose another model, or apply to the Cyber Verification Program: "
                + "https://support.claude.com/en/articles/14604842" : null;
    }

    @Override
    public Optional<Path> locate(String configured) {
        String exe = AiProvider.exe("claude");
        List<Path> l = new ArrayList<>(AiProvider.glob(ToolLocator.home(), ".local", "bin", exe));
        for (String editor : List.of(".vscode", ".vscode-insiders", ".cursor", ".windsurf")) {
            l.addAll(AiProvider.glob(ToolLocator.home(), editor, "extensions", "anthropic.claude-code-*", "resources", "native-binary", exe));
        }
        Path local = AiProvider.envDir("LOCALAPPDATA", "Library", "Application Support"), roaming = AiProvider.envDir("APPDATA", "Library", "Application Support");
        l.addAll(AiProvider.glob(local, "Claude-Data", "*", "claude-code", "*", "*", exe));
        l.addAll(AiProvider.glob(local, "Claude-Data", "*", "claude-code", "*", exe));
        for (Path base : List.of(local, roaming)) {
            l.addAll(AiProvider.glob(base, "Claude", "claude-code", "*", exe));
            l.addAll(AiProvider.glob(base, "Claude", "claude-code", "*", "*", exe));
        }
        return AiProvider.pick(configured, "claude", l);
    }

    @Override
    public Account account(Path bin) {
        String s = Procs.run(List.of(bin.toString(), "auth", "status", "--json"), null, this::environment, 20).output();
        return account(Json.tryTree(s.substring(Math.max(0, s.indexOf('{')))));
    }

    /** A key in the environment beats the subscription in headless runs, and the CLI's status already takes that into account. */
    static Account account(JsonNode n) {
        if (n == null || !n.has("loggedIn")) return new Account(null, null, null);
        if (!n.path("loggedIn").asBoolean()) return new Account(false, null, null);
        String method = n.path("authMethod").asText(""), plan = n.path("subscriptionType").asText("");
        if (n.hasNonNull("apiKeySource") || method.startsWith("api_key") || !n.path("apiProvider").asText("firstParty").equals("firstParty")) return new Account(true, "api", null);
        return new Account(true, plan.isEmpty() ? null : "plan", plan.isEmpty() ? null : plan);
    }

    @Override
    public String signInCommand() {
        return "claude auth login";
    }

    @Override
    public List<String> command(Path bin, Launch l) throws IOException {
        ObjectNode cfg = Json.obj();
        ObjectNode srv = cfg.putObject("mcpServers").putObject("omniburp").put("type", "http").put("url", l.mcpUrl());
        srv.putObject("headers").put("Authorization", "Bearer ${" + TOKEN_ENV + "}");
        Path file = l.workDir().resolve("mcp.json");
        Files.writeString(file, Json.write(cfg), StandardCharsets.UTF_8);
        List<String> c = new ArrayList<>(List.of(bin.toString(), "-p", "--output-format", "stream-json", "--verbose", "--model", l.model()));
        if (!l.effort().isBlank()) c.addAll(List.of("--effort", l.effort()));
        c.addAll(List.of("--mcp-config", file.toString(), "--strict-mcp-config", "--tools", "", "--allowedTools", "mcp__omniburp",
                "--permission-mode", "dontAsk", "--setting-sources", "", "--no-session-persistence", "--disable-slash-commands"));
        return c;
    }

    @Override
    public void environment(Map<String, String> env) {
        // started from inside a Claude session (e.g. the desktop app): do not borrow that session's identity
        boolean nested = env.containsKey("CLAUDECODE");
        env.keySet().removeIf(k -> k.equals("CLAUDECODE") || k.startsWith("CLAUDE_CODE_") && nested || k.equals("CODEX_API_KEY") || k.equals("OPENAI_API_KEY"));
        if (nested) env.keySet().removeIf(k -> k.startsWith("ANTHROPIC_"));
        env.put("MCP_TOOL_TIMEOUT", "600000");
        env.put("MAX_MCP_OUTPUT_TOKENS", "40000");
        env.put("DISABLE_AUTOUPDATER", "1");
    }

    @Override
    public void parse(JsonNode e, Sink sink) {
        switch (e.path("type").asText()) {
            case "system" -> {
                String sub = e.path("subtype").asText();
                if (sub.equals("model_refusal_fallback")) {
                    String to = e.path("fallback_model").asText("another model");
                    sink.info("Safeguards declined a step on " + e.path("original_model").asText("this model") + "; Claude Code continued with " + to + ".");
                } else if (sub.equals("model_refusal_no_fallback")) {
                    sink.info("Safeguards declined a step. " + safeguardHint("safeguard"));
                }
                if (!sub.equals("init")) return;
                for (JsonNode s : e.path("mcp_servers")) {
                    if (s.path("name").asText().equals("omniburp") && s.path("status").asText().matches("failed|needs-auth|disabled")) {
                        sink.error("Claude Code could not connect to OmniBurp's tools (" + s.path("status").asText() + ")");
                    }
                }
            }
            case "rate_limit_event" -> {
                JsonNode i = e.path("rate_limit_info");
                sink.allowance(i.path("status").asText().equals("rejected") && !i.path("isUsingOverage").asBoolean(), UsageLimit.millis(i.path("resetsAt").asLong()));
            }
            case "assistant" -> {
                if (e.hasNonNull("error")) return;   // repeated in the result event
                for (JsonNode b : e.path("message").path("content")) if (b.path("type").asText().equals("text")) sink.text(b.path("text").asText());
            }
            case "result" -> {
                ObjectNode u = Json.obj();
                JsonNode us = e.path("usage");
                u.put("inputTokens", us.path("input_tokens").asLong() + us.path("cache_read_input_tokens").asLong() + us.path("cache_creation_input_tokens").asLong());
                u.put("outputTokens", us.path("output_tokens").asLong());
                if (e.has("total_cost_usd")) u.put("costUsd", e.path("total_cost_usd").asDouble());
                u.put("turns", e.path("num_turns").asInt());
                sink.usage(u);
                String text = e.path("result").asText("");
                if (e.path("is_error").asBoolean() || !e.path("subtype").asText("success").equals("success")) {
                    if (text.isBlank()) for (JsonNode x : e.path("errors")) text += (text.isEmpty() ? "" : "; ") + x.asText();
                    sink.error(text.isBlank() ? e.path("subtype").asText() : text);
                } else if (UsageLimit.only(text)) {
                    sink.error(text);
                } else {
                    sink.result(text);
                }
            }
            default -> { }
        }
    }
}
