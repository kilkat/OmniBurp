package com.omniburp.scan.checks;

import com.omniburp.collect.ApiRepository;
import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.tools.Toolchain;
import com.omniburp.util.Text;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** SQL injection detection and DBMS identification via sqlmap, fed with the captured raw request. */
public class SqlmapCheck implements ScanCheck {
    private static final Pattern PARAM = Pattern.compile("^Parameter: (.+?) \\((.+)\\)\\s*$");
    private static final Pattern TYPE = Pattern.compile("^\\s+Type: (.+)$");
    private static final Pattern TITLE = Pattern.compile("^\\s+Title: (.+)$");
    private static final Pattern PAYLOAD = Pattern.compile("^\\s+Payload: (.+)$");
    private static final Pattern DBMS = Pattern.compile("back-end DBMS: (.+)$");

    private final Toolchain toolchain;

    public SqlmapCheck(Toolchain toolchain) {
        this.toolchain = toolchain;
    }

    @Override
    public String id() {
        return "sqlmap";
    }

    @Override
    public String name() {
        return "sqlmap";
    }

    @Override
    public String category() {
        return "Injection";
    }

    @Override
    public String engine() {
        return "sqlmap";
    }

    @Override
    public String description() {
        return "sqlmapproject/sqlmap on the captured raw request (all parameters, cookies at level ≥ 2): boolean, error, UNION, "
                + "stacked and time-based techniques with DBMS identification.";
    }

    @Override
    public String unavailable() {
        if (toolchain.sqlmap().isEmpty()) return "sqlmap is not installed — Settings → Tools → Install";
        if (toolchain.python().isEmpty()) return "Python interpreter not found — set it in Settings";
        return null;
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.select("level", "Level", "1", OptionSpec.choices("1", "1 (default)", "2", "2 (+cookies)", "3", "3 (+headers)", "4", "4", "5", "5"), null),
                OptionSpec.select("risk", "Risk", "1", OptionSpec.choices("1", "1 (safe)", "2", "2 (+heavy time-based)", "3", "3 (+OR-based)"), null),
                OptionSpec.text("technique", "Techniques", "BEU", "B boolean, E error, U union, S stacked, T time, Q inline"),
                OptionSpec.text("dbms", "DBMS", "", "Skip fingerprinting, e.g. MySQL"),
                OptionSpec.number("timeout", "Per-endpoint timeout (s)", 300, null));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return !ep.webSocket() && Probes.hasParams(ep);
    }

    @Override
    public void run(ScanContext ctx) throws Exception {
        Path script = toolchain.sqlmap().orElseThrow();
        Path python = toolchain.pythonFor(toolchain.sqlmap().orElse(null)).orElseThrow();
        String level = String.valueOf(ctx.optInt("level", 1, 1, 5));
        String risk = String.valueOf(ctx.optInt("risk", 1, 1, 3));
        String tech = ctx.optText("technique", "BEU").toUpperCase();
        if (!tech.matches("[BEUSTQ]{1,6}")) throw new IllegalArgumentException("Techniques must be letters from BEUSTQ");
        String dbms = ctx.optText("dbms", "");
        if (!dbms.isEmpty() && !dbms.matches("[A-Za-z0-9 .]+")) throw new IllegalArgumentException("Invalid DBMS name");
        int timeout = ctx.optInt("timeout", 300, 30, 7200);
        ctx.requireProxy();
        ctx.warnIfNotBurp();
        for (Endpoint e : ctx.targets()) {
            if (ctx.cancelled()) return;
            Path dir = Files.createTempDirectory("omniburp-sqlmap-");
            try {
                RawRequest r = RawRequest.parse(e.latest().request);
                r.version = "HTTP/1.1";
                r.removeHeader("Accept-Encoding");
                r.setHeader(ApiRepository.TOOL_HEADER, "sqlmap");
                for (var h : ctx.settings().programHeaders()) r.setHeader(h.name, h.value);
                Path req = dir.resolve("request.txt");
                Files.writeString(req, r.toRaw(), StandardCharsets.UTF_8);
                List<String> cmd = new ArrayList<>(List.of(python.toString(), script.toString(), "-r", req.toString(), "--batch",
                        "--disable-coloring", "--level", level, "--risk", risk, "--technique", tech, "--output-dir", dir.resolve("out").toString(),
                        "--flush-session", "--answers", "follow=N"));
                if ("https".equalsIgnoreCase(e.scheme)) cmd.add("--force-ssl");
                if (ctx.settings().rate() > 0) cmd.addAll(List.of("--delay", String.format(java.util.Locale.ROOT, "%.3f", 1.0 / ctx.settings().rate())));
                if (!dbms.isEmpty()) cmd.addAll(List.of("--dbms", dbms));
                String proxy = ctx.settings().proxyUrl();
                if (proxy != null) cmd.addAll(List.of("--proxy", proxy));
                List<String> out = new ArrayList<>();
                Thread watchdog = watchdog(ctx, timeout);
                int exit;
                try {
                    exit = ToolRunner.run(ctx, cmd, script.getParent(), Map.of("PYTHONIOENCODING", "utf-8", "PYTHONUTF8", "1"), line -> {
                        synchronized (out) {
                            out.add(line);
                        }
                        ctx.log(line);
                    });
                } finally {
                    watchdog.interrupt();
                }
                List<Finding> fs;
                synchronized (out) {
                    fs = parse(out);
                }
                for (Finding f : fs) ctx.finding(f.endpoint(e));
                if (fs.isEmpty()) ctx.log(e.method + " " + e.path + ": no injectable parameter (exit " + exit + ")");
            } finally {
                ToolRunner.deleteTree(dir);
            }
            ctx.progress();
        }
    }

    /** Kills the running tool process after {@code seconds} by cancelling via the job's process set. */
    private static Thread watchdog(ScanContext ctx, int seconds) {
        Thread t = new Thread(() -> {
            try {
                Thread.sleep(seconds * 1000L);
                ctx.warn("timed out after " + seconds + " s");
                ctx.killProcesses();
            } catch (InterruptedException ignored) {
                // finished in time
            }
        }, "omniburp-sqlmap-watchdog");
        t.setDaemon(true);
        t.start();
        return t;
    }

    /** Parses sqlmap's injection summary into one finding per parameter. */
    public static List<Finding> parse(List<String> lines) {
        Map<String, Finding> byParam = new LinkedHashMap<>();
        String dbms = null;
        Finding cur = null;
        StringBuilder techniques = null;
        for (String line : lines) {
            Matcher dm = DBMS.matcher(line);
            if (dm.find()) dbms = dm.group(1).trim();
            Matcher pm = PARAM.matcher(line);
            if (pm.matches()) {
                String place = pm.group(2).trim();
                String name = pm.group(1).trim();
                String key = place + ":" + name;
                cur = byParam.computeIfAbsent(key, k -> Finding.of("high", "SQL injection confirmed by sqlmap").confidence("certain"));
                cur.location = place.toLowerCase() + ":" + name;
                techniques = new StringBuilder(Text.nz(cur.evidence));
                continue;
            }
            if (cur == null) continue;
            if (line.startsWith("---")) {
                if (techniques != null && techniques.length() > 0) cur.evidence = techniques.toString().trim();
                continue;
            }
            Matcher tm = TYPE.matcher(line);
            if (tm.matches()) techniques.append(tm.group(1).trim()).append('\n');
            Matcher ti = TITLE.matcher(line);
            if (ti.matches()) techniques.append("  ").append(ti.group(1).trim()).append('\n');
            Matcher pl = PAYLOAD.matcher(line);
            if (pl.matches()) {
                techniques.append("  payload: ").append(pl.group(1).trim()).append('\n');
                if (cur.payload == null) cur.payload = pl.group(1).trim();
            }
            cur.evidence = techniques.toString().trim();
        }
        List<Finding> out = new ArrayList<>(byParam.values());
        for (Finding f : out) {
            f.detail = "sqlmap confirmed an injection point" + (dbms != null ? "; back-end DBMS: " + dbms : "")
                    + ". Use sqlmap with --dbs / --dump on an authorised target to assess impact.";
            f.remediation = "Use parameterised queries / prepared statements; never concatenate input into SQL.";
            f.response = String.join("\n", lines.subList(Math.max(0, lines.size() - 120), lines.size()));
            if (dbms != null) f.extra("dbms", dbms);
        }
        return out;
    }
}
