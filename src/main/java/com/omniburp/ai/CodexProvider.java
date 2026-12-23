package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.tools.Procs;
import com.omniburp.tools.ToolLocator;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** OpenAI Codex ({@code codex exec}). */
public final class CodexProvider implements AiProvider {
    public static final Set<String> PROGRAMS = Set.of("standard", "daybreak_blue", "daybreak_red");
    private static final Pattern NO_ACCESS = Pattern.compile("(?i)Daybreak (isn't|is not) (available|enabled)|not supported when using Codex|requires a newer version of Codex|"
            + "\\bmodel\\b.{0,80}(does not exist|not found|no access|not have access)|access program.{0,80}(not |unavailable|denied)");
    private static final Pattern SAFEGUARD = Pattern.compile("(?i)cyber|flagged|usage polic");
    private static final List<String> EFFORTS = List.of("low", "medium", "high", "xhigh");

    @Override
    public String id() {
        return "codex";
    }

    @Override
    public String name() {
        return "GPT Codex";
    }

    static Path home() {
        return AiProvider.envDir("CODEX_HOME", ".codex");
    }

    /** What the signed-in account can use, from the model list Codex keeps on disk; a short built-in list before the first run. */
    @Override
    public List<Model> models() {
        // the CLI's own list; other clients keep theirs beside it, possibly for another account
        List<Path> files = new ArrayList<>(AiProvider.glob(home(), "models_cache.json"));
        if (files.isEmpty()) {
            files.addAll(AiProvider.glob(home(), "models_cache*.json"));
            files.sort(java.util.Comparator.comparingLong((Path f) -> -f.toFile().lastModified()));
        }
        for (Path f : files) {
            try {
                List<Model> l = parseModels(Json.tryTree(Files.readString(f, StandardCharsets.UTF_8)));
                if (!l.isEmpty()) return l;
            } catch (java.io.IOException ignored) {
                // being rewritten
            }
        }
        return Stream.of("gpt-6.3-astra", "gpt-6-astra", "gpt-6-sol", "gpt-6-luna").map(id -> new Model(id, id, null, false, EFFORTS, List.of())).toList();
    }

    /** Models in the provider's order; the ones that only run under a Daybreak program last. */
    static List<Model> parseModels(JsonNode cache) {
        List<Model> out = new ArrayList<>();
        if (cache == null) return out;
        for (JsonNode m : cache.path("models")) {
            String id = m.path("slug").asText();
            if (id.isEmpty() || m.path("visibility").asText().equals("hide")) continue;
            List<String> efforts = new ArrayList<>();
            for (JsonNode l : m.path("supported_reasoning_levels")) {
                String e = l.isObject() ? l.path("effort").asText() : l.asText();
                // "ultra" and "persistent" are multi-agent / long-running modes, not suited to one bounded run
                if (!e.isEmpty() && !e.equals("ultra") && !e.equals("persistent")) efforts.add(e);
            }
            JsonNode access = m.path("available_access_programs");
            boolean daybreak = access.path("daybreak_availability").asText("available").equals("available");
            Set<String> programs = new LinkedHashSet<>();
            access.path("cyber").forEach(p -> {
                if (daybreak || !p.asText().startsWith("daybreak")) programs.add(p.asText());
            });
            boolean restricted = access.path("cyber").size() > 0 && !programs.contains("standard");
            boolean blue = programs.stream().anyMatch(p -> p.startsWith("daybreak"));
            out.add(new Model(id, m.path("display_name").asText(id), blue ? "Daybreak" : null, restricted, efforts, List.copyOf(programs)));
        }
        out.sort(java.util.Comparator.comparing(Model::restricted));   // stable
        return out;
    }

    @Override
    public boolean accessDenied(String message) {
        return !message.startsWith("Model metadata") && NO_ACCESS.matcher(message).find();
    }

    /** Drops the Daybreak program first, then the model. */
    @Override
    public List<Choice> fallbacks(Choice c) {
        List<Choice> out = new ArrayList<>();
        List<Model> all = models();
        boolean restricted = all.stream().anyMatch(m -> m.id().equals(c.model()) && m.restricted()) || c.model().contains("daybreak");
        if (c.program().startsWith("daybreak") && !restricted) out.add(new Choice(c.model(), "standard"));
        all.stream().filter(m -> !m.restricted() && !m.id().equals(c.model())).limit(2).forEach(m -> out.add(new Choice(m.id(), "")));
        return out;
    }

    @Override
    public String safeguardHint(String message) {
        return SAFEGUARD.matcher(message).find() ? "OpenAI's cyber safeguards stopped the model. Narrow the goal, choose another model, or request Daybreak (trusted cyber access) for your account." : null;
    }

    @Override
    public Optional<Path> locate(String configured) {
        String exe = AiProvider.exe("codex");
        List<Path> l = new ArrayList<>(AiProvider.glob(home(), "plugins", ".plugin-appserver", exe));
        l.addAll(AiProvider.glob(home(), "packages", "standalone", "*", exe));
        l.addAll(AiProvider.glob(AiProvider.envDir("LOCALAPPDATA", ".local", "share"), "OpenAI", "Codex", "bin", "*", exe));
        for (String editor : List.of(".vscode", ".vscode-insiders", ".cursor", ".windsurf")) {
            l.addAll(AiProvider.glob(ToolLocator.home(), editor, "extensions", "openai.chatgpt-*", "bin", "*", exe));
        }
        if (!ToolLocator.WINDOWS) l.addAll(AiProvider.glob(Path.of("/Applications/Codex.app/Contents/Resources"), exe));
        return AiProvider.pick(configured, "codex", l);
    }

    @Override
    public Account account(Path bin) {
        return account(Procs.run(List.of(bin.toString(), "login", "status"), null, this::environment, 20).output(), !Text.blank(System.getenv("CODEX_API_KEY")));
    }

    /** {@code key}: CODEX_API_KEY is set, which {@code codex exec} prefers to the saved sign-in and {@code login status} does not mention. */
    static Account account(String status, boolean key) {
        String s = status.toLowerCase(java.util.Locale.ROOT);
        if (key) return new Account(true, "api", null);
        if (s.contains("not logged in")) return new Account(false, null, null);
        if (!s.contains("logged in")) return new Account(null, null, null);
        return new Account(true, s.contains("api key") ? "api" : s.contains("chatgpt") ? "plan" : null, s.contains("chatgpt") ? "ChatGPT" : null);
    }

    @Override
    public String signInCommand() {
        return "codex login";
    }

    @Override
    public List<String> command(Path bin, Launch l) {
        List<String> c = new ArrayList<>(List.of(bin.toString(), "exec", "--json", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config",
                "--ignore-rules", "-s", "read-only", "-C", l.workDir().toString(), "-m", l.model()));
        List<String> cfg = new ArrayList<>(List.of(
                "mcp_servers.omniburp.url=" + l.mcpUrl(),
                "mcp_servers.omniburp.bearer_token_env_var=" + TOKEN_ENV,
                "mcp_servers.omniburp.tool_timeout_sec=600",
                "mcp_servers.omniburp.default_tools_approval_mode=approve",
                "features.shell_tool=false",
                "web_search=disabled"));
        if (!l.effort().isBlank()) cfg.add("model_reasoning_effort=" + l.effort());
        for (String x : cfg) c.addAll(List.of("-c", x));
        if (!l.program().isBlank()) c.addAll(List.of("--cyber-access-program", l.program()));
        c.add("-");
        return c;
    }

    @Override
    public void environment(Map<String, String> env) {
        env.keySet().removeIf(k -> k.startsWith("ANTHROPIC_") || k.startsWith("CLAUDE"));
    }

    @Override
    public void parse(JsonNode e, Sink sink) {
        switch (e.path("type").asText()) {
            case "item.completed" -> {
                JsonNode i = e.path("item");
                switch (i.path("type").asText()) {
                    case "agent_message" -> {
                        sink.text(i.path("text").asText());
                        sink.result(i.path("text").asText());   // the last one is the final answer
                    }
                    case "mcp_tool_call" -> {
                        String err = i.path("error").path("message").asText("");
                        if (!err.isEmpty()) sink.info("Codex: " + i.path("tool").asText() + ": " + err);
                    }
                    case "error" -> sink.info(i.path("message").asText());
                    default -> { }
                }
            }
            case "turn.completed" -> {
                JsonNode us = e.path("usage");
                sink.usage(Json.obj().put("inputTokens", us.path("input_tokens").asLong()).put("outputTokens", us.path("output_tokens").asLong()));
            }
            case "turn.failed" -> sink.error(message(e.path("error").path("message").asText("turn failed")));
            case "error" -> sink.info(message(e.path("message").asText()));   // retries; a real failure ends in turn.failed
            default -> { }
        }
    }

    /** API errors arrive as a JSON document inside the message. */
    private static String message(String s) {
        JsonNode n = Json.tryTree(s);
        if (n == null) return s;
        String m = n.path("error").path("message").asText(n.path("detail").asText(n.path("message").asText()));
        return m.isEmpty() ? s : m;
    }
}
