package com.omniburp.scan;

import com.omniburp.model.Endpoint;

import java.util.List;

/**
 * One selectable check in the Scanner. Built-in checks send their own probes through the configured
 * {@link com.omniburp.net.HttpSender}; tool-backed checks (nuclei, sqlmap, SSTImap) run an external process.
 * Register new checks in {@link ScanManager} — the dashboard renders them (and their options) generically.
 */
public interface ScanCheck {
    String id();

    String name();

    /** Vulnerability category used to group checks in the UI. */
    String category();

    String description();

    /** "built-in" or the external tool's name. */
    default String engine() {
        return "built-in";
    }

    /** Repeats actions on the target for real, so it is only run when the operator ticks it, never as part of a preset. */
    default boolean optIn() {
        return false;
    }

    default List<OptionSpec> options() {
        return List.of();
    }

    /** Null when the check can run, otherwise why not (e.g. the tool is not installed). */
    default String unavailable() {
        return null;
    }

    /** Whether this endpoint gives the check something to test. Non-applicable targets are skipped. */
    default boolean appliesTo(Endpoint ep) {
        return ep.latest() != null;
    }

    void run(ScanContext ctx) throws Exception;
}
