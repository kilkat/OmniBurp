package com.omniburp.lab;

import com.omniburp.OmniBurpCore;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;

import java.util.List;

/**
 * {@code ./gradlew runLab}: starts the Java / Python / Node labs, crawls them into an OmniBurp core and prints the dashboard URL,
 * so every feature can be tried by hand against real vulnerable targets. Ctrl+C stops everything.
 */
public final class LabMain {
    private LabMain() {}

    public static void main(String[] args) throws Exception {
        SettingsStore store = SettingsStore.memory();
        store.save("{\"proxyEnabled\":false,\"autoDetectProxy\":false}");
        OmniBurpCore core = new OmniBurpCore("dev", store, new JdkHttpSender(), List::of, s -> System.out.println("[omniburp] " + s));
        VulnLab java = new VulnLab();
        ExternalLab py = ExternalLab.python(core.toolchain.python()).orElse(null);
        ExternalLab node = ExternalLab.node().orElse(null);
        LabCrawler crawler = new LabCrawler(core.repo);
        crawler.crawlJava(java.base());
        if (py != null) crawler.crawlPython(py.base());
        if (node != null) crawler.crawlNode(node.base());
        ProtocolLab protocols = new ProtocolLab();
        new ProtocolCrawler(core.repo, protocols).crawl();
        String url = core.start(args.length > 0 ? Integer.parseInt(args[0]) : 17998);
        LabCrawler.labSummary(java, py, node).forEach(System.out::println);
        System.out.println("Protocols  " + protocols.base() + " (pages, upload, SOAP, GraphQL, postbacks), " + protocols.wsBase() + " (WebSocket)");
        System.out.println("Dashboard  " + url);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            core.stop();
            java.close();
            protocols.close();
            if (py != null) py.close();
            if (node != null) node.close();
        }));
        Thread.currentThread().join();
    }
}
