package com.omniburp.fuzz;

import java.util.ArrayList;
import java.util.List;

/** Body of POST /api/fuzz/jobs. */
public class FuzzRequest {
    public List<String> endpointIds = new ArrayList<>();
    /** Insertion point keys (e.g. "QUERY:uid"); applied to every selected endpoint that has them. */
    public List<String> points = new ArrayList<>();
    public String mode = "sniper";           // sniper, clusterbomb, pitchfork
    public PayloadSpec payload = new PayloadSpec();
    public MatchRules rules = new MatchRules();
    public Integer threads;
    public Integer rate;
}
