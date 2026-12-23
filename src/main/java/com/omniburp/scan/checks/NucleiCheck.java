package com.omniburp.scan.checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Template-based scanning (CVEs, misconfigurations, exposures, technology-specific templates) via nuclei. */
public class NucleiCheck implements ScanCheck {
    private final Toolchain toolchain;

    public NucleiCheck(Toolchain toolchain) {
        this.toolchain = toolchain;
    }

    @Override
    public String id() {
        return "nuclei";
    }

    @Override
    public String name() {
        return "Nuclei templates";
    }

    @Override
    public String category() {
        return "Known vulnerabilities (CVE)";
    }

    @Override
    public String engine() {
        return "nuclei";
    }

    @Override
    public String description() {
        return "ProjectDiscovery nuclei templates: CVEs, misconfigurations and exposures for the selected URLs or their origins. "
                + "Can pick template tags from the technology fingerprint (Spring, PHP, Express, …).";
    }

    @Override
    public String unavailable() {
        return toolchain.nuclei().isPresent() ? null : "nuclei is not installed — Settings → Tools → Install, or set its path";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.multi("severities", "Severities", List.of("critical", "high", "medium"),
                        OptionSpec.choices("critical", "critical", "high", "high", "medium", "medium", "low", "low", "info", "info"), null),
                OptionSpec.bool("fingerprintTags", "Use fingerprinted technologies as tags", false,
                        "Adds tags such as springboot, php, express from the passive fingerprint"),
                OptionSpec.text("tags", "Tags", "", "Comma separated, e.g. cve,exposure"),
                OptionSpec.text("templates", "Templates path", "", "File or folder; empty = default templates"),
                OptionSpec.bool("rootsOnly", "Scan origins only", false, "One URL per host instead of every endpoint URL"),
                OptionSpec.number("rateLimit", "Rate limit (req/s, 0 = default)", 0, null));
    }

    @Override
    public void run(ScanContext ctx) throws Exception {
        Path bin = toolchain.nuclei().orElseThrow(() -> new IllegalStateException("nuclei not found"));
        List<String> sev = new ArrayList<>();
        for (String s : ctx.optList("severities", List.of())) {
            String v = s.toLowerCase(Locale.ROOT);
            if (!Finding.SEVERITIES.contains(v)) throw new IllegalArgumentException("Unknown severity " + v);
            sev.add(v);
        }
        Set<String> tags = new LinkedHashSet<>();
        String userTags = ctx.optText("tags", "");
        if (!userTags.isEmpty()) {
            if (!userTags.matches("[A-Za-z0-9_,\\-. ]+")) throw new IllegalArgumentException("Tags may contain letters, digits, '-', '_', ','");
            for (String t : userTags.split(",")) if (!t.isBlank()) tags.add(t.trim());
        }
        if (ctx.optBool("fingerprintTags", false)) {
            Set<String> techs = new LinkedHashSet<>();
            Fingerprint.byOrigin(ctx.targets()).values().forEach(m -> techs.addAll(m.keySet()));
            Set<String> fp = Fingerprint.tags(techs);
            ctx.log("fingerprint tags: " + (fp.isEmpty() ? "(none)" : String.join(",", fp)));
            tags.addAll(fp);
        }
        String templates = ctx.optText("templates", "");
        int rate = ctx.optInt("rateLimit", 0, 0, 10000);
        Set<String> urls = new LinkedHashSet<>();
        for (Endpoint e : ctx.targets()) urls.add(ctx.optBool("rootsOnly", false) ? e.origin : e.latest().url);
        ctx.requireProxy();
        ctx.warnIfNotBurp();

        Path dir = Files.createTempDirectory("omniburp-nuclei-");
        try {
            // nuclei needs its template store before it can match anything. With -duc (disable update
            // check) it will not fetch templates itself, so a fresh install would otherwise just exit
            // non-zero with nothing to run. Download them once, out-of-band (never through the Burp proxy).
            ensureTemplates(ctx, bin, dir, templates);
            if (ctx.cancelled()) return;

            Path list = dir.resolve("targets.txt");
            Files.write(list, urls, StandardCharsets.UTF_8);
            List<String> cmd = new ArrayList<>(List.of(bin.toString(), "-l", list.toString(), "-jsonl", "-silent", "-nc", "-duc"));
            if (!sev.isEmpty()) cmd.addAll(List.of("-severity", String.join(",", sev)));
            if (!tags.isEmpty()) cmd.addAll(List.of("-tags", String.join(",", tags).replace(" ", "")));
            if (!templates.isEmpty()) cmd.addAll(List.of("-t", templates));
            int limit = rate > 0 ? rate : ctx.settings().rate();
            if (limit > 0) cmd.addAll(List.of("-rl", String.valueOf(limit)));
            for (var h : ctx.settings().programHeaders()) cmd.addAll(List.of("-H", h.name + ": " + h.value));
            String proxy = ctx.settings().proxyUrl();
            if (proxy != null) cmd.addAll(List.of("-proxy", proxy));
            cmd.addAll(List.of("-H", ApiRepository.TOOL_HEADER + ": nuclei"));
            int[] count = {0};
            StringBuilder lastDiag = new StringBuilder();
            int exit = ToolRunner.run(ctx, cmd, dir, null, line -> {
                String t = line.trim();
                JsonNode n = t.startsWith("{") ? Json.tryTree(t) : null;
                if (n != null && n.has("template-id")) {
                    ctx.finding(toFinding(n, ctx.targets()));
                    count[0]++;
                } else if (!t.isEmpty()) {
                    ctx.log(t);
                }
            }, line -> { if (!line.isBlank()) { lastDiag.setLength(0); lastDiag.append(line.trim()); } });
            ctx.log("nuclei exited with " + exit + " · " + count[0] + " finding(s)");
            if (exit != 0 && count[0] == 0 && !ctx.cancelled()) {
                String diag = lastDiag.toString();
                // Not every non-zero exit is an error: an empty template selection, or no hosts
                // reachable, legitimately yields zero findings. Only surface a hard failure for
                // genuine faults, and always include the tool's own last line so it is actionable.
                if (isBenignExit(diag)) {
                    ctx.log("nuclei finished with no findings (exit " + exit + "): " + (diag.isEmpty() ? "nothing matched" : diag));
                } else {
                    throw new IllegalStateException("nuclei exited with code " + exit
                            + (diag.isEmpty() ? " — see the log" : " — " + diag));
                }
            }
        } finally {
            ToolRunner.deleteTree(dir);
        }
    }

    /** True when a non-zero nuclei exit is an expected "nothing to do" outcome rather than a fault. */
    private static boolean isBenignExit(String diag) {
        String d = diag.toLowerCase(Locale.ROOT);
        return d.contains("no templates")
                || d.contains("no valid templates")
                || d.contains("could not find any")
                || d.contains("no results found")
                || d.contains("executing 0")
                || d.contains("no hosts")
                || d.contains("no inputs");
    }

    /**
     * Ensures nuclei has a template store. Runs {@code nuclei -update-templates} once (tracked by a
     * sentinel under the OmniBurp home) so later scans stay fast. A custom template path skips this,
     * as does an already-populated default store. Best effort: a failure here is logged, not fatal.
     */
    private void ensureTemplates(ScanContext ctx, Path bin, Path cwd, String templates) {
        if (!templates.isEmpty()) return; // user pointed at their own templates
        Path sentinel = Path.of(System.getProperty("user.home", "."), ".omniburp", ".nuclei-templates-ok");
        if (Files.exists(sentinel)) return;
        try {
            ctx.log("nuclei: first run on this machine — fetching templates (nuclei -update-templates)…");
            // No -proxy here: template downloads go straight to ProjectDiscovery, never through Burp.
            int exit = ToolRunner.run(ctx, List.of(bin.toString(), "-update-templates", "-silent", "-nc"), cwd, null, line -> {});
            if (exit == 0 && !ctx.cancelled()) {
                Files.createDirectories(sentinel.getParent());
                Files.writeString(sentinel, "ok", StandardCharsets.UTF_8);
                ctx.log("nuclei: templates ready");
            } else if (!ctx.cancelled()) {
                ctx.log("nuclei: template fetch returned " + exit + " — continuing; an existing store may still be present");
            }
        } catch (Exception e) {
            ctx.log("nuclei: template fetch failed (" + e.getMessage() + ") — continuing with whatever store exists");
        }
    }

    static Finding toFinding(JsonNode n, List<Endpoint> targets) {
        JsonNode info = n.path("info");
        String sev = info.path("severity").asText("info").toLowerCase(Locale.ROOT);
        if (!Finding.SEVERITIES.contains(sev)) sev = "info";
        String matched = n.path("matched-at").asText(n.path("host").asText());
        Finding f = Finding.of(sev, info.path("name").asText(n.path("template-id").asText()));
        Endpoint best = null;
        for (Endpoint e : targets) {
            if (matched.startsWith(e.latest().url) || (best == null && matched.startsWith(e.origin))) best = e;
        }
        f.endpoint(best);
        f.url = matched;
        f.confidence = "firm";
        f.location = n.path("type").asText(null);
        String matcher = n.path("matcher-name").asText("");
        String extracted = n.has("extracted-results") ? Json.write(n.get("extracted-results")) : "";
        f.evidence(("template " + n.path("template-id").asText() + (matcher.isEmpty() ? "" : " · matcher " + matcher)
                + (extracted.isEmpty() ? "" : " · " + extracted)).trim());
        if (info.hasNonNull("description")) f.detail(Text.truncate(info.path("description").asText(), 2000));
        if (info.hasNonNull("remediation")) f.remediation(info.path("remediation").asText());
        if (n.hasNonNull("request")) f.request = Text.truncate(n.path("request").asText(), 40000);
        if (n.hasNonNull("response")) f.response = Text.truncate(n.path("response").asText(), 60000);
        f.extra("templateId", n.path("template-id").asText());
        if (info.has("tags")) f.extra("tags", info.get("tags").isArray() ? String.join(",", Json.MAPPER.convertValue(info.get("tags"), String[].class)) : info.get("tags").asText());
        if (info.has("reference")) f.extra("reference", Json.write(info.get("reference")));
        if (n.hasNonNull("curl-command")) f.extra("curl", Text.truncate(n.path("curl-command").asText(), 4000));
        return f;
    }
}
