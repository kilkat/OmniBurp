package com.omniburp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.omniburp.burp.CollaboratorOob;
import com.omniburp.burp.MontoyaHttpSender;
import com.omniburp.burp.OmniBurpTab;
import com.omniburp.burp.TrafficCollector;
import com.omniburp.project.HostProject;
import com.omniburp.project.Projects;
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

            @Override
            public HostProject host() {
                return burpProject(api);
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
        core.repeater = (host, port, tls, raw, tab) -> api.repeater().sendToRepeater(MontoyaHttpSender.request(host, port, tls, raw), tab);
        core.historyImport = () -> collector.requestImport(true);
        collector.importSince(Projects.until(store.host()));   // traffic of the Burp project that OmniBurp has not seen yet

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

    /** Keeps its values in the Burp project file; those of a temporary project end with Burp. */
    static HostProject burpProject(MontoyaApi api) {
        return new HostProject() {
            @Override
            public String name() {
                try {
                    String n = api.project().name();
                    return n == null || n.isBlank() || n.toLowerCase(java.util.Locale.ROOT).startsWith("temporary") ? null : n.replaceFirst("(?i)\\.burp$", "");
                } catch (Throwable e) {
                    return null;   // older Burp
                }
            }

            @Override
            public String get(String key) {
                try {
                    return api.persistence().extensionData().getString("omniburp." + key);
                } catch (Throwable e) {
                    return null;
                }
            }

            @Override
            public void set(String key, String value) {
                try {
                    if (value == null) api.persistence().extensionData().deleteString("omniburp." + key);
                    else api.persistence().extensionData().setString("omniburp." + key, value);
                } catch (Throwable e) {
                    api.logging().logToError("OmniBurp: " + e);
                }
            }
        };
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
