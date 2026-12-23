package com.omniburp.lab;

import com.omniburp.OmniBurpCore;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * {@code ./gradlew runLab}: starts the Java / Python / Node labs, crawls them into an OmniBurp core and prints the dashboard URL,
 * so every feature can be tried by hand against real vulnerable targets. Ctrl+C stops everything.
 */
public final class LabMain {
    private LabMain() {}

    public static void main(String[] args) throws Exception {
        // -Domniburp.data=<dir>: keeps the projects, to try what a restart leaves
        String data = System.getProperty("omniburp.data");
        SettingsStore store = data == null ? SettingsStore.memory() : SettingsStore.file(Path.of(data, "settings.json").toAbsolutePath(), Path.of(data).toAbsolutePath());
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        OmniBurpCore core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> System.out.println("[omniburp] " + s));
        VulnLab java = new VulnLab();
        ExternalLab py = ExternalLab.python(core.toolchain.python()).orElse(null);
        ExternalLab node = ExternalLab.node().orElse(null);
        ProtocolLab protocols = new ProtocolLab();
        BountyLab bounty = new BountyLab();
        core.oobService = bounty.oob;
        if (core.repo.endpoints().isEmpty()) {
            LabCrawler crawler = new LabCrawler(core.repo);
            crawler.crawlJava(java.base());
            if (py != null) crawler.crawlPython(py.base());
            if (node != null) crawler.crawlNode(node.base());
            new ProtocolCrawler(core.repo, protocols).crawl();
            bounty.browse(core.repo);
        }
        // -Domniburp.fakeAi=<dir>: a scripted stand-in for the AI programs, to try the screens without an account
        String fake = System.getProperty("omniburp.fakeAi");
        if (fake != null) {
            String cli = FakeCli.install(Files.createDirectories(Path.of(fake).toAbsolutePath())).toString();
            core.settings.update(com.omniburp.util.Json.obj().put("claudePath", cli).put("codexPath", cli));
        }
        String url = core.start(args.length > 0 ? Integer.parseInt(args[0]) : 17998);
        LabCrawler.labSummary(java, py, node).forEach(System.out::println);
        System.out.println("Protocols  " + protocols.base() + " (pages, upload, SOAP, GraphQL, postbacks), " + protocols.wsBase() + " (WebSocket)");
        System.out.println("Bounty     " + bounty.base() + " (script bundle with source map, CORS, 403 bypass, hidden parameter, race, blind SSRF)");
        System.out.println("Dashboard  " + url);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            core.stop();
            java.close();
            protocols.close();
            bounty.close();
            if (py != null) py.close();
            if (node != null) node.close();
        }));
        Thread.currentThread().join();
    }
}
