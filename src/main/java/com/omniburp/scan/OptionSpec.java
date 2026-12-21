package com.omniburp.scan;

import java.util.List;

/**
 * Describes one option of a check so the dashboard can render it generically.
 * type: bool, number, text, textarea, select, multi.
 */
public record OptionSpec(String key, String label, String type, Object def, List<Choice> choices, String help) {
    /** A select / multi choice. */
    public record Choice(String value, String label) {}

    public static OptionSpec bool(String key, String label, boolean def, String help) {
        return new OptionSpec(key, label, "bool", def, List.of(), help);
    }

    public static OptionSpec number(String key, String label, double def, String help) {
        return new OptionSpec(key, label, "number", def, List.of(), help);
    }

    public static OptionSpec text(String key, String label, String def, String help) {
        return new OptionSpec(key, label, "text", def, List.of(), help);
    }

    public static OptionSpec textarea(String key, String label, String def, String help) {
        return new OptionSpec(key, label, "textarea", def, List.of(), help);
    }

    public static OptionSpec select(String key, String label, String def, List<Choice> choices, String help) {
        return new OptionSpec(key, label, "select", def, choices, help);
    }

    public static OptionSpec multi(String key, String label, List<String> def, List<Choice> choices, String help) {
        return new OptionSpec(key, label, "multi", def, choices, help);
    }

    public static List<Choice> choices(String... valueLabel) {
        java.util.ArrayList<Choice> c = new java.util.ArrayList<>();
        for (int i = 0; i + 1 < valueLabel.length; i += 2) c.add(new Choice(valueLabel[i], valueLabel[i + 1]));
        return c;
    }
}
