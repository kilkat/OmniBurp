package com.omniburp.model;

/** An HTTP header (name/value). */
public class Header {
    public String name;
    public String value;

    public Header() {}

    public Header(String name, String value) {
        this.name = name;
        this.value = value;
    }

    @Override
    public String toString() {
        return name + ": " + value;
    }
}
