package com.omniburp.fuzz;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Body of POST /api/fuzz/jobs. */
public class FuzzRequest {
    public List<String> endpointIds = new ArrayList<>();
    /** Insertion point keys (e.g. "QUERY:uid"); applied to every selected endpoint that has them. */
    public List<String> points = new ArrayList<>();
    public String mode = "sniper";           // sniper, clusterbomb, pitchfork
    public PayloadSpec payload = new PayloadSpec();
    public MatchRules rules = new MatchRules();
    /** Payloads per insertion point key, in addition to {@link #payload}; selects the native engine in sniper mode. */
    public Map<String, List<String>> pointPayloads;
    /** Encode payloads for their location (URL, JSON, XML …) instead of inserting them verbatim. SMART always encodes. */
    public boolean encode;
    public Integer threads;
    public Integer rate;
}
