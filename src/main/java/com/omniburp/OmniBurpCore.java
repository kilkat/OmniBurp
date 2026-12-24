package com.omniburp;

import com.omniburp.ai.AiOrchestrator;
import com.omniburp.ai.TestExamples;
import com.omniburp.code.AuditStore;
import com.omniburp.code.CodeBase;
import com.omniburp.code.RouteProbe;
import com.omniburp.code.Sast;
import com.omniburp.collect.ApiRepository;
import com.omniburp.fuzz.FuzzEngine;
import com.omniburp.idor.IdorEngine;
import com.omniburp.net.HttpSender;
import com.omniburp.net.OobService;
import com.omniburp.net.OobTracker;
import com.omniburp.net.ProtocolSender;
import com.omniburp.project.Projects;
import com.omniburp.server.ApiServer;
import com.omniburp.settings.AppSettings;
import com.omniburp.settings.BurpProxyDetector;
import com.omniburp.settings.SettingsStore;
import com.omniburp.scan.ScanManager;
import com.omniburp.scan.ScanServices;
import com.omniburp.scan.checks.DeserializationCheck;
import com.omniburp.scan.checks.RaceCheck;
import com.omniburp.scan.checks.OobCheck;
import com.omniburp.scan.checks.HiddenParamsCheck;
import com.omniburp.scan.checks.CorsCheck;
import com.omniburp.scan.checks.AccessBypassCheck;
import com.omniburp.scan.checks.FrameworkCheck;
import com.omniburp.scan.checks.IdorCheck;
import com.omniburp.scan.checks.JwtCheck;
import com.omniburp.scan.checks.NucleiCheck;
import com.omniburp.scan.checks.PrototypePollutionCheck;
import com.omniburp.scan.checks.SqliCheck;
import com.omniburp.scan.checks.SqlmapCheck;
import com.omniburp.scan.checks.SstiCheck;
import com.omniburp.scan.checks.SstimapCheck;
import com.omniburp.scan.checks.YsoserialCheck;
import com.omniburp.tools.Toolchain;

import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/** Wires every component together. Shared by the Burp extension and the standalone DevServer. */
public class OmniBurpCore {
    public final ApiRepository repo = new ApiRepository();
    public final AppSettings settings;
    public final Toolchain toolchain;
    public final BurpProxyDetector proxyDetector;
    public final FuzzEngine fuzz;
    public final IdorEngine idor;
    public final ScanManager scans;
    public final HttpSender sender;
    public final CodeBase code;
    public final RouteProbe probe;
    public final Sast sast;
    /** Conclusions of AI code audits. */
    public final AuditStore audits;
    public final AiOrchestrator ai;
    /** Folders that keep everything above, one per assessment. */
    public final Projects projects;
    public final ApiServer server;
    /** "burp" inside Burp Suite, "dev" for the standalone DevServer. */
    public final String mode;
    private final Consumer<String> log;
    /** Re-reads Burp's proxy history into the repository; null outside Burp. */
    public volatile Runnable historyImport;
    public final OobTracker oob;
    /** Receives callbacks from targets; Burp Collaborator inside Burp Suite Professional. */
    public volatile OobService oobService = OobService.NONE;
    /** Opens a request in a tab of Burp Repeater. */
    public interface Repeater {
        void open(String host, int port, boolean tls, String raw, String tab);
    }

    /** Null outside Burp. */
    public volatile Repeater repeater;
    /** Writes tests of code audit issues as packets. */
    public final TestExamples examples = new TestExamples(this);
    /** Burp's current scope verdict for a URL (null = no scope defined); always null outside Burp. */
    public volatile Function<String, Boolean> scopeCheck = url -> null;

    public OmniBurpCore(String mode, SettingsStore store, HttpSender sender, Supplier<List<String>> burpOptions, Consumer<String> log) {
        this.mode = mode;
        this.log = log;
        this.settings = new AppSettings(store);
        this.sender = new ProtocolSender(sender, settings::programHeaders, settings::rate);
        repo.setCaptureMode(() -> settings.get().captureMode);
        this.toolchain = new Toolchain(settings);
        this.proxyDetector = new BurpProxyDetector(burpOptions);
        this.fuzz = new FuzzEngine(repo, settings, toolchain, this.sender, log);
        this.idor = new IdorEngine(repo, this.sender, log);
        this.code = new CodeBase(repo, log);
        repo.setTap(code::observe);
        this.oob = new OobTracker(() -> oobService);
        this.scans = new ScanManager(new ScanServices(repo, settings, toolchain, this.sender, idor), log);
        // Scanner checks, in display order. Add new checks here; the dashboard renders them generically.
        scans.register(new IdorCheck(idor));
        scans.register(new JwtCheck());
        scans.register(new AccessBypassCheck());
        scans.register(new CorsCheck());
        scans.register(new SqliCheck());
        scans.register(new SqlmapCheck(toolchain));
        scans.register(new SstiCheck());
        scans.register(new SstimapCheck(toolchain));
        scans.register(new PrototypePollutionCheck());
        scans.register(new OobCheck(oob));
        scans.register(new DeserializationCheck());
        scans.register(new YsoserialCheck(toolchain));
        scans.register(new RaceCheck());
        scans.register(new HiddenParamsCheck(repo, code));
        scans.register(new FrameworkCheck());
        scans.register(new NucleiCheck(toolchain));
        this.probe = new RouteProbe(repo, this.sender);
        this.sast = new Sast(code, toolchain, settings);
        this.audits = new AuditStore(log);
        this.ai = new AiOrchestrator(this);
        this.projects = new Projects(this, store.dataDir(), store.host());
        this.server = new ApiServer(this);
    }

    /** Starts the dashboard; returns the URL including the access token. */
    public String start(int preferredPort) throws Exception {
        String url = server.start(preferredPort);
        repo.setOwnPort(server.port());
        projects.start();
        if (settings.get().autoDetectProxy) {
            Thread t = new Thread(() -> {
                try {
                    BurpProxyDetector.Result r = proxyDetector.detect();
                    if (r.port != null && r.port != settings.get().proxyPort) {
                        settings.setProxyPort(r.port);
                        log.accept("Burp proxy listener detected on port " + r.port + " (" + r.source + ")");
                    }
                } catch (RuntimeException e) {
                    log.accept("Proxy auto-detect failed: " + e.getMessage());
                }
            }, "omniburp-proxy-detect");
            t.setDaemon(true);
            t.start();
        }
        return url;
    }

    public void log(String s) {
        log.accept(s);
    }

    public void stop() {
        server.stop();
        ai.shutdown();
        code.shutdown();
        sast.shutdown();
        oob.shutdown();
        fuzz.shutdown();
        idor.shutdown();
        scans.shutdown();
        toolchain.shutdown();
        projects.close();
    }
}
