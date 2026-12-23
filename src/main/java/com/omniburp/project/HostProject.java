package com.omniburp.project;

/** The Burp project file in use. Each file remembers which OmniBurp project its results belong to. */
public interface HostProject {
    /** The project's name in Burp; null for a temporary project. */
    String name();

    /** A value kept inside the project file; null when there is none. */
    String get(String key);

    void set(String key, String value);
}
