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

/** Claude Code ({@code claude -p}). */
public final class ClaudeProvider implements AiProvider {
    private static final List<String> EFFORTS = List.of("low", "medium", "high", "xhigh", "max");
    private static final String CVP = "CVP";

    @Override
    public String id() {
        return "claude";
    }

    @Override
    public String name() {
        return "Claude Code";
    }

    /** The Cyber Verification Program has no model ids of its own: an approved organisation gets fewer refusals on these models. */
    @Override
    public List<Model> models() {
        return List.of(
                new Model("claude-opus-5-6", "Opus 5.6", CVP, true, EFFORTS, List.of()),
                new Model("claude-sonnet-5-6", "Sonnet 5.6", CVP, true, EFFORTS, List.of()),
                new Model("claude-mythos-5-2", "Mythos 5.2", CVP + " (verified organisations only)", true, EFFORTS, List.of()),
                new Model("claude-fable-5-2", "Fable 5.2", null, false, EFFORTS, List.of()),
                new Model("claude-haiku-5-5", "Haiku 5.5", null, false, List.of(), List.of()));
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
    public Boolean signedIn(Path bin) {
        String s = Procs.run(List.of(bin.toString(), "auth", "status", "--json"), null, this::environment, 20).output();
        JsonNode n = Json.tryTree(s.substring(Math.max(0, s.indexOf('{'))));
        return n != null && n.has("loggedIn") ? n.path("loggedIn").asBoolean() : null;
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
                if (!e.path("subtype").asText().equals("init")) return;
                for (JsonNode s : e.path("mcp_servers")) {
                    if (s.path("name").asText().equals("omniburp") && s.path("status").asText().matches("failed|needs-auth|disabled")) {
                        sink.error("Claude Code could not connect to OmniBurp's tools (" + s.path("status").asText() + ")");
                    }
                }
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
                } else {
                    sink.result(text);
                }
            }
            default -> { }
        }
    }
}
