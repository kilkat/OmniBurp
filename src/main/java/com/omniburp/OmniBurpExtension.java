package com.omniburp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.omniburp.burp.CollaboratorOob;
import com.omniburp.burp.MontoyaHttpSender;
import com.omniburp.burp.OmniBurpTab;
import com.omniburp.burp.TrafficCollector;
import com.omniburp.settings.SettingsStore;

import java.util.ArrayList;
import java.util.List;

/** Burp Suite entry point (Montoya API). */
public class OmniBurpExtension implements BurpExtension {
    private static final String PREF_KEY = "omniburp.settings";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(Version.NAME);
        SettingsStore store = new SettingsStore() {
            public String load() {
                return api.persistence().preferences().getString(PREF_KEY);
            }

            public void save(String value) {
                api.persistence().preferences().setString(PREF_KEY, value);
            }

            @Override
            public java.nio.file.Path dataDir() {
                return com.omniburp.tools.ToolLocator.home().resolve(".omniburp");
            }
        };
        OmniBurpCore core = new OmniBurpCore("burp", store, new MontoyaHttpSender(api), () -> burpOptions(api),
                api.logging()::logToOutput);
        TrafficCollector collector = new TrafficCollector(api, core.repo);
        api.proxy().registerRequestHandler(collector);
        api.proxy().registerResponseHandler(collector);
        api.proxy().registerWebSocketCreationHandler(collector);
        api.scope().registerScopeChangeHandler(change -> collector.scopeChanged());
        core.scopeCheck = collector::inScope;
        core.oobService = new CollaboratorOob(api);
        core.historyImport = () -> collector.requestImport(true);
        collector.requestImport(false);   // traffic already in the project

        String url;
        try {
            url = core.start(0);
        } catch (Exception e) {
            api.logging().logToError("OmniBurp: dashboard failed to start: " + e);
            return;
        }
        api.logging().logToOutput(Version.NAME + " " + Version.VERSION + " loaded.");
        api.logging().logToOutput("Dashboard: " + url);
        api.userInterface().registerSuiteTab(Version.NAME, new OmniBurpTab(url, () -> {
            var s = core.repo.stats();
            return s.path("endpoints").asInt() + " endpoints · " + s.path("exchanges").asLong() + " exchanges · proxy "
                    + (core.settings.proxyUrl() == null ? "off" : core.settings.proxyUrl());
        }));
        api.extension().registerUnloadingHandler(() -> {
            collector.shutdown();
            core.stop();
            api.logging().logToOutput(Version.NAME + " unloaded.");
        });
    }

    private static List<String> burpOptions(MontoyaApi api) {
        List<String> out = new ArrayList<>();
        try {
            out.add(api.burpSuite().exportProjectOptionsAsJson("proxy.request_listeners"));
        } catch (Throwable ignored) {
            // older Burp
        }
        try {
            out.add(api.burpSuite().exportUserOptionsAsJson("proxy.request_listeners"));
        } catch (Throwable ignored) {
            // not a user option
        }
        return out;
    }
}
