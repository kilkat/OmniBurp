package com.omniburp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.tools.Procs;
import com.omniburp.tools.ToolLocator;
import com.omniburp.util.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * An AI coding CLI used headless as the orchestrator. OmniBurp never handles its credentials: the user signs in to the CLI once,
 * and the CLI gets no tools except OmniBurp's own MCP server.
 */
public interface AiProvider {
    /**
     * {@code restricted}: only accounts admitted to a special programme can run it. {@code programs}: cyber access programs this
     * account may combine with the model (Codex), empty when not applicable.
     */
    record Model(String id, String label, String note, boolean restricted, List<String> efforts, List<String> programs) {}

    /** What to run: a model and, for Codex, a cyber access program. */
    record Choice(String model, String program) {}

    record Launch(String model, String effort, String program, String mcpUrl, Path workDir) {}

    /** Receives what the CLI prints. */
    interface Sink {
        void text(String s);

        void result(String s);

        void info(String s);

        void error(String s);

        void usage(ObjectNode u);

        /** What the CLI says about the account's allowance; {@code resetsAt} is 0 when unknown. */
        default void allowance(boolean usedUp, long resetsAt) {}
    }

    String TOKEN_ENV = "OMNIBURP_MCP_TOKEN";

    String id();

    String name();

    List<Model> models();

    /** Newest installed binary, or the configured one. */
    Optional<Path> locate(String configured);

    /**
     * {@code signedIn} is null when the CLI cannot tell. {@code billing} says what a run draws on: "plan" for a subscription's
     * allowance, "api" for an account billed by usage, null when unknown. {@code plan} is the subscription's name, if given.
     */
    record Account(Boolean signedIn, String billing, String plan) {}

    Account account(Path bin);

    String signInCommand();

    /** Whether the provider said that this account cannot use the chosen model or program (rather than any other failure). */
    boolean accessDenied(String message);

    /** What to try next, best first, when the account cannot use {@code c}. Only choices that need no special access. */
    List<Choice> fallbacks(Choice c);

    /** Advice for a failure caused by the provider's own safeguards, or null. */
    String safeguardHint(String message);

    /** The sign-in command as it can be pasted into a terminal: with the full path when the CLI is not on PATH. */
    default String signIn(Path bin) {
        String[] c = signInCommand().split(" ", 2);
        return ToolLocator.find(null, c[0]).isPresent() ? signInCommand() : (ToolLocator.WINDOWS ? "& " : "") + '"' + bin + "\" " + c[1];
    }

    List<String> command(Path bin, Launch l) throws IOException;

    /** Adjusts the inherited environment. */
    void environment(Map<String, String> env);

    void parse(JsonNode event, Sink sink);

    default ObjectNode describe(String configured) {
        Optional<Path> bin = locate(configured);
        ObjectNode o = Json.obj().put("id", id()).put("name", name()).put("signIn", bin.map(this::signIn).orElse(signInCommand()));
        o.set("models", Json.valueToTree(models()));
        o.put("installed", bin.isPresent());
        if (bin.isEmpty()) return o;
        o.put("path", bin.get().toString());
        // the last line: warnings may come first
        String[] out = Procs.run(List.of(bin.get().toString(), "--version"), null, this::environment, 20).output().trim().split("\\R");
        o.put("version", out[out.length - 1].trim());
        Account a = account(bin.get());
        if (a.signedIn() != null) o.put("signedIn", a.signedIn());
        if (a.billing() != null) o.put("billing", a.billing());
        if (a.plan() != null) o.put("plan", a.plan());
        return o;
    }

    // ------------------------------------------------------------------ locating versioned installs

    Pattern VERSION = Pattern.compile("(\\d+)\\.(\\d+)\\.(\\d+)");

    /** Expands a path whose segments may contain {@code *}. */
    static List<Path> glob(Path base, String... segments) {
        List<Path> level = List.of(base);
        for (String s : segments) {
            List<Path> next = new ArrayList<>();
            for (Path p : level) {
                if (!s.contains("*")) {
                    next.add(p.resolve(s));
                    continue;
                }
                Pattern re = Pattern.compile(Pattern.quote(s).replace("*", "\\E.*\\Q"));
                try (Stream<Path> l = Files.list(p)) {
                    l.filter(x -> re.matcher(x.getFileName().toString()).matches()).forEach(next::add);
                } catch (IOException ignored) {
                    // not there
                }
            }
            level = next;
        }
        return level.stream().filter(Files::isRegularFile).toList();
    }

    /** Orders by the last x.y.z in the path. */
    static long version(Path p) {
        Matcher m = VERSION.matcher(p.toString());
        long v = 0;
        while (m.find()) v = Long.parseLong(m.group(1)) * 1_000_000_000_000L + Long.parseLong(m.group(2)) * 1_000_000 + Long.parseLong(m.group(3));
        return v;
    }

    /** Configured path, then a native binary on PATH, then the newest bundled one, then a script shim on PATH. */
    static Optional<Path> pick(String configured, String name, List<Path> bundled) {
        if (configured != null && !configured.isBlank()) {
            Path p = Path.of(configured.trim());
            return Files.isRegularFile(p) ? Optional.of(p) : Optional.empty();
        }
        Optional<Path> onPath = ToolLocator.find(null, name);
        if (onPath.isPresent() && !onPath.get().toString().matches("(?i).*\\.(cmd|bat)$")) return onPath;
        Optional<Path> best = bundled.stream().max(java.util.Comparator.comparingLong(AiProvider::version).thenComparingLong(p -> p.toFile().lastModified()));
        return best.isPresent() ? best : onPath;
    }

    static String exe(String name) {
        return ToolLocator.WINDOWS ? name + ".exe" : name;
    }

    static Path envDir(String var, String... fallback) {
        String v = System.getenv(var);
        Path p = v == null || v.isBlank() ? ToolLocator.home() : Path.of(v);
        if (v == null || v.isBlank()) for (String f : fallback) p = p.resolve(f);
        return p;
    }
}
