package com.omniburp;

import com.omniburp.net.JdkHttpSender;
import com.omniburp.settings.SettingsStore;
import com.omniburp.tools.ToolLocator;

import java.util.List;

/**
 * Runs the dashboard without Burp (no Montoya API) for UI work and visual QA.
 *
 * <pre>java -cp build/libs/omniburp-all.jar com.omniburp.DevServer [--port N] [--no-demo]</pre>
 */
public final class DevServer {
    private DevServer() {}

    public static void main(String[] args) throws Exception {
        int port = 0;
        boolean demo = true;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--port") && i + 1 < args.length) port = Integer.parseInt(args[++i]);
            else if (args[i].equals("--no-demo")) demo = false;
        }
        // apart from the projects of real assessments
        SettingsStore store = SettingsStore.file(ToolLocator.home().resolve(".omniburp").resolve("dev-settings.json"), ToolLocator.home().resolve(".omniburp").resolve("dev"));
        OmniBurpCore[] holder = new OmniBurpCore[1];
        JdkHttpSender sender = new JdkHttpSender(() -> holder[0].settings.proxyAddress() == null ? null
                : new java.net.InetSocketAddress(holder[0].settings.get().proxyHost, holder[0].settings.get().proxyPort));
        OmniBurpCore core = new OmniBurpCore("dev", store, sender, List::of, s -> System.out.println("[omniburp] " + s));
        holder[0] = core;
        if (demo && core.repo.endpoints().isEmpty()) DemoData.seed(core.repo, "https://shop.example.test");
        String url = core.start(port);
        System.out.println(Version.NAME + " DevServer " + Version.VERSION);
        System.out.println("Dashboard: " + url);
        Runtime.getRuntime().addShutdownHook(new Thread(core::stop));
        Thread.currentThread().join();
    }
}
