package com.omniburp.settings;

import com.omniburp.project.HostProject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Persists a settings blob. Burp uses its preferences store; the DevServer uses a file. */
public interface SettingsStore {
    String load();

    void save(String value);

    /** Folder that holds the projects; null keeps everything in memory. */
    default Path dataDir() {
        return null;
    }

    /** The Burp project file in use; null outside Burp. */
    default HostProject host() {
        return null;
    }

    static SettingsStore memory() {
        return new SettingsStore() {
            private String v;

            public String load() {
                return v;
            }

            public void save(String value) {
                v = value;
            }
        };
    }

    /** {@code data}: folder for the projects, or null to save nothing but the settings. */
    static SettingsStore file(Path p, Path data) {
        return new SettingsStore() {
            @Override
            public Path dataDir() {
                return data;
            }

            public String load() {
                try {
                    return Files.exists(p) ? Files.readString(p, StandardCharsets.UTF_8) : null;
                } catch (IOException e) {
                    return null;
                }
            }

            public void save(String value) {
                try {
                    Files.createDirectories(p.getParent());
                    Files.writeString(p, value, StandardCharsets.UTF_8);
                } catch (IOException ignored) {
                    // best effort
                }
            }
        };
    }
}
