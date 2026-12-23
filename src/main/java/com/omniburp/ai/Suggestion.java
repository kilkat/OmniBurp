package com.omniburp.ai;

import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A test the model recommends for one endpoint; the operator decides whether to run it. */
public class Suggestion {
    public String id;
    public String runId;
    public String model;
    public String endpointId;
    public String title;
    public String vulnClass = "";
    public String priority = "medium";   // high, medium, low
    public String why = "";
    public String tactic = "";
    public String expected = "";
    public String impact = "";
    /** Scanner checks to run. */
    public List<String> checks = new ArrayList<>();
    /** Smart fuzzing sets to use. */
    public List<String> sets = new ArrayList<>();
    /** Payloads by insertion point key. */
    public Map<String, List<String>> payloads = new LinkedHashMap<>();
    /** The code it is based on, if any. */
    public ObjectNode code;
    public long ts = System.currentTimeMillis();
}
