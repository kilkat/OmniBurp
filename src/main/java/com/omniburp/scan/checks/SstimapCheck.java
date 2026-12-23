package com.omniburp.scan.checks;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.AuthDetector;
import com.omniburp.model.Endpoint;
import com.omniburp.model.Header;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Json;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Server-side template injection confirmation and exploitation capability mapping via SSTImap. */
public class SstimapCheck implements ScanCheck {
    private static final Pattern PARAM = Pattern.compile("^\\s*([A-Za-z]+)?\\s*parameter:\\s*(.+)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern FIELD = Pattern.compile("^\\s*(Engine|Injection|Context|OS|Technique|Template)\\s*:\\s*(.+)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern CAP = Pattern.compile("^\\s{2,}(.+?):\\s*(ok|no|yes|true|false)\\s*$", Pattern.CASE_INSENSITIVE);

    private final Toolchain toolchain;

    public SstimapCheck(Toolchain toolchain) {
        this.toolchain = toolchain;
    }

    @Override
    public String id() {
        return "sstimap";
    }

    @Override
    public String name() {
        return "SSTImap";
    }

    @Override
    public String category() {
        return "Injection";
    }

    @Override
    public String engine() {
        return "SSTImap";
    }

    @Override
    public String description() {
        return "vladko312/SSTImap: confirms SSTI across 20+ engines (Jinja2, Twig, FreeMarker, Velocity, ERB, EJS, Pug, …) and reports "
                + "what it can exploit (code eval, OS command, file read/write).";
    }

    @Override
    public String unavailable() {
        if (toolchain.sstimap().isEmpty()) return "SSTImap is not installed — Settings → Tools → Install";
        if (toolchain.python().isEmpty()) return "Python interpreter not found — set it in Settings";
        return null;
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.select("level", "Level", "1", OptionSpec.choices("1", "1 (fast)", "2", "2", "3", "3", "4", "4", "5", "5 (all contexts)"), null),
                OptionSpec.text("engine", "Engine", "", "Limit to one engine, e.g. jinja2"));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return !ep.webSocket() && Probes.hasParams(ep);
    }

    @Override
    public void run(ScanContext ctx) throws Exception {
        Path script = toolchain.sstimap().orElseThrow();
        Path python = toolchain.pythonFor(toolchain.sstimap().orElse(null)).orElseThrow();
        int level = ctx.optInt("level", 1, 1, 5);
        String engine = ctx.optText("engine", "");
        if (!engine.isEmpty() && !engine.matches("[A-Za-z0-9_]+")) throw new IllegalArgumentException("Invalid engine name");
        ctx.requireProxy();
        ctx.warnIfNotBurp();
        for (Endpoint e : ctx.targets()) {
            if (ctx.cancelled()) return;
            List<String> out = new ArrayList<>();
            int exit = ToolRunner.run(ctx, command(ctx, python, script, e, level, engine), script.getParent(),
                    Map.of("PYTHONIOENCODING", "utf-8", "PYTHONUTF8", "1"), line -> {
                        synchronized (out) {
                            out.add(line);
                        }
                        ctx.log(line);
                    });
            ObjectNode r;
            synchronized (out) {
                r = parse(out);
            }
            if (r.path("vulnerable").asBoolean()) {
                String eng = r.path("engine").asText("");
                StringBuilder caps = new StringBuilder();
                for (var c : r.path("capabilities")) caps.append(c.path("name").asText()).append(": ").append(c.path("value").asText()).append('\n');
                Finding f = Finding.of("high", "SSTI confirmed by SSTImap" + (eng.isEmpty() ? "" : " (" + eng + ")")).endpoint(e)
                        .at(r.path("parameter").asText(null), null).confidence("certain")
                        .evidence((r.path("technique").asText("") + " " + r.path("injection").asText("")).trim())
                        .detail("SSTImap identified a template injection point." + (caps.length() > 0 ? " Capabilities:\n" + caps : ""))
                        .remediation("Never build templates from user input; pass data as template variables.");
                f.response = r.path("output").asText();
                ctx.finding(f);
            } else {
                ctx.log(e.method + " " + e.path + ": not injectable" + (exit != 0 ? " (exit " + exit + ")" : ""));
                if (exit != 0) ctx.warn("exited with code " + exit + " for " + e.method + " " + e.path + " — Python dependencies installed?");
            }
            ctx.progress();
        }
    }

    private List<String> command(ScanContext ctx, Path python, Path script, Endpoint e, int level, String engine) {
        RawRequest r = RawRequest.parse(e.latest().request);
        List<String> cmd = new ArrayList<>(List.of(python.toString(), script.toString(), "-u", e.latest().url));
        if (!"GET".equals(e.method)) cmd.addAll(List.of("-m", e.method));
        if (r.body != null && !r.body.isEmpty()) cmd.addAll(List.of("-d", r.body));
        for (Header h : r.headers) {
            String n = h.name.toLowerCase(Locale.ROOT);
            if (n.equals("cookie") || n.equals("content-type") || AuthDetector.isAuthHeader(n)) cmd.addAll(List.of("-H", h.name + ": " + h.value));
        }
        cmd.addAll(List.of("-H", ApiRepository.TOOL_HEADER + ": sstimap", "-l", String.valueOf(level)));
        for (Header h : ctx.settings().programHeaders()) cmd.addAll(List.of("-H", h.name + ": " + h.value));
        if (ctx.settings().rate() > 0) cmd.addAll(List.of("--delay", String.format(Locale.ROOT, "%.3f", 1.0 / ctx.settings().rate())));
        if (!engine.isEmpty()) cmd.addAll(List.of("-e", engine));
        String proxy = ctx.settings().proxyUrl();
        if (proxy != null) cmd.addAll(List.of("--proxy", proxy));
        return cmd;
    }

    /** Parses SSTImap console output. */
    public static ObjectNode parse(List<String> lines) {
        ObjectNode f = Json.obj();
        boolean vulnerable = false;
        boolean inPoint = false;
        ArrayNode caps = Json.arr();
        List<String> tail = new ArrayList<>();
        for (String raw : lines) {
            String line = raw.replace("\r", "");
            String lower = line.toLowerCase(Locale.ROOT);
            if (lower.contains("identified the following injection point")) {
                vulnerable = true;
                inPoint = true;
            }
            if (inPoint) {
                Matcher pm = PARAM.matcher(line);
                if (pm.matches() && !f.has("parameter")) {
                    f.put("parameter", pm.group(2).trim());
                    if (pm.group(1) != null) f.put("location", pm.group(1).trim());
                }
                Matcher fm = FIELD.matcher(line);
                if (fm.matches()) {
                    String key = fm.group(1).toLowerCase(Locale.ROOT);
                    if (!f.has(key)) f.put(key, fm.group(2).trim());
                }
                Matcher cm = CAP.matcher(line);
                if (cm.matches()) caps.addObject().put("name", cm.group(1).trim()).put("value", cm.group(2).trim());
            }
            if (!line.isBlank()) tail.add(line);
        }
        f.put("vulnerable", vulnerable);
        if (!caps.isEmpty()) f.set("capabilities", caps);
        int from = Math.max(0, tail.size() - 80);
        f.put("output", String.join("\n", tail.subList(from, tail.size())));
        return f;
    }
}
