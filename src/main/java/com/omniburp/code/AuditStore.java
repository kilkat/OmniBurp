package com.omniburp.code;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.project.Folder;
import com.omniburp.scan.Finding;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * What the AI concluded about each code unit, and the vulnerabilities it found. Kept in one file per site in the project's folder,
 * so the results outlive Burp and unchanged code is not audited twice.
 */
public final class AuditStore {
    public static final Set<String> STATUSES = Set.of("open", "verified", "false-positive", "fixed");

    /** The outcome for one unit. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Result {
        public String unit;
        public String file;
        public String name;
        public int line;
        /** vulnerable, clean, unclear or library. */
        public String verdict;
        public String note = "";
        public String model;
        public long ts = System.currentTimeMillis();
    }

    /** A vulnerability found by reading code. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Issue {
        public String id;
        public String site;
        public String unit;
        public String fileId;
        public String file;
        public String name;
        public int line;
        public int column = 1;
        /** Where the vulnerable expression ends; 0 when an earlier version saved the issue. */
        public int endLine;
        public int endColumn;
        /** Its distance from the start of the unit, its length and the hash of its text, to find it again after the code moved. */
        public int offset;
        public int length;
        public String mark;
        /** The marked code as it was then, see {@link CodeView}. */
        public ObjectNode view;
        public String lang;
        public String title;
        public String vulnClass = "";
        public String cwe = "";
        public String severity = "medium";
        /** How sure the reading is: firm or tentative. Certainty needs a request, see {@link #status}. */
        public String confidence = "tentative";
        /** open: read in the code only; verified: proven with a request; false-positive and fixed. */
        public String status = "open";
        /** From the attacker's input to the dangerous operation. */
        public String flow = "";
        public String detail = "";
        public String payload = "";
        /** How to check it against the running application. */
        public String test = "";
        /** The test written out: {kind: http, browser or none, requests, url, html, expected}; null when an earlier version saved the issue. */
        public ObjectNode example;
        public String impact = "";
        public String remediation = "";
        public String route = "";
        public String endpointId;
        public String code = "";
        public String model;
        public String note = "";
        /** Exchange that proved it, credentials masked. */
        public String request;
        public String response;
        public long ts = System.currentTimeMillis();
        public long updated = System.currentTimeMillis();
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class Site {
        public String site;
        public Map<String, Result> units = new LinkedHashMap<>();
        public List<Issue> issues = new ArrayList<>();
    }

    private static final String SUB = "audits";

    private volatile Folder folder = Folder.none();
    private final Consumer<String> log;
    private final Map<String, Site> sites = new TreeMap<>();
    private final AtomicLong version = new AtomicLong();

    public AuditStore(Consumer<String> log) {
        this.log = log;
    }

    /** Shows the audits of another project. */
    public synchronized void open(Folder f) {
        folder = f;
        sites.clear();
        read(f, log).forEach(s -> sites.put(s.site, s));
        version.incrementAndGet();
    }

    private static List<Site> read(Folder f, Consumer<String> log) {
        List<Site> l = new ArrayList<>();
        List<String> names = List.of();
        try {
            names = f.list(SUB, ".json");
        } catch (IOException e) {
            log.accept("Saved audits could not be read: " + e.getMessage());
        }
        for (String n : names) {
            try {
                Site s = Json.convert(f.read(SUB + "/" + n), Site.class);
                if (s != null && s.site != null) l.add(s);
            } catch (IOException | RuntimeException e) {
                log.accept("Saved audit " + n + " could not be read: " + e.getMessage());
            }
        }
        return l;
    }

    /** What is saved in a project, per site: units read and vulnerabilities by severity. */
    public static List<ObjectNode> index(Folder f, Consumer<String> log) {
        return read(f, log).stream().map(AuditStore::describe).toList();
    }

    public synchronized List<ObjectNode> index() {
        return sites.values().stream().map(AuditStore::describe).toList();
    }

    private static ObjectNode describe(Site s) {
        ObjectNode o = Json.obj().put("site", s.site).put("units", s.units.size()).put("issues", s.issues.size());
        ObjectNode sev = o.putObject("severities");
        for (Issue i : s.issues) if (i.status.equals("open") || i.status.equals("verified")) sev.put(i.severity, sev.path(i.severity).asInt() + 1);
        o.put("ts", Math.max(s.units.values().stream().mapToLong(r -> r.ts).max().orElse(0), s.issues.stream().mapToLong(i -> i.updated).max().orElse(0)));
        return o;
    }

    public long version() {
        return version.get();
    }

    /** The store's key for a file: its origin, or the local source folder. */
    public static String site(String origin, Path folder) {
        return origin != null ? origin : "folder:" + folder;
    }

    private Site of(String site) {
        return sites.computeIfAbsent(site, k -> {
            Site s = new Site();
            s.site = k;
            return s;
        });
    }

    private void save(Site s) {
        version.incrementAndGet();
        try {
            folder.write(name(s.site), s);
        } catch (IOException e) {
            log.accept("The audit of " + s.site + " could not be saved: " + e.getMessage());
        }
    }

    private static String name(String site) {
        String n = site.replaceFirst("^\\w+://", "").replaceAll("[^A-Za-z0-9.-]+", "_");
        return SUB + "/" + (n.length() > 60 ? n.substring(n.length() - 60) : n) + "-" + Text.sha1(site).substring(0, 8) + ".json";
    }

    // ------------------------------------------------------------------ units

    public synchronized Result result(String site, String unit) {
        Site s = sites.get(site);
        return s == null ? null : s.units.get(unit);
    }

    /** Saves a unit's outcome together with its issues; issues of an earlier audit of the same unit are replaced unless judged. */
    public synchronized List<Issue> record(String site, Result r, List<Issue> issues) {
        Site s = of(site);
        s.units.put(r.unit, r);
        List<Issue> old = s.issues.stream().filter(i -> r.unit.equals(i.unit)).toList();
        List<Issue> out = new ArrayList<>();
        for (Issue i : issues) {
            i.site = site;
            i.unit = r.unit;
            Issue same = old.stream().filter(x -> x.title.equalsIgnoreCase(i.title) || !Text.blank(i.vulnClass) && x.vulnClass.equalsIgnoreCase(i.vulnClass) && x.line == i.line && x.column == i.column).findFirst().orElse(null);
            if (same != null && !same.status.equals("open")) {
                out.add(same);   // the operator or a request has settled this one
                continue;
            }
            i.id = same != null ? same.id : "c-" + Text.randomToken(4);
            if (same != null) s.issues.remove(same);
            s.issues.add(i);
            out.add(i);
        }
        s.issues.removeIf(i -> old.contains(i) && i.status.equals("open") && !out.contains(i));
        save(s);
        return out;
    }

    /** Adds an issue that did not come from a unit audit. */
    public synchronized Issue add(String site, Issue i) {
        Site s = of(site);
        for (Issue x : s.issues) if (x.title.equalsIgnoreCase(i.title) && java.util.Objects.equals(x.file, i.file) && x.line == i.line) return x;
        i.site = site;
        i.id = "c-" + Text.randomToken(4);
        s.issues.add(i);
        save(s);
        return i;
    }

    /** How many units were read, per site. */
    public synchronized Map<String, Integer> audited() {
        Map<String, Integer> m = new TreeMap<>();
        sites.forEach((k, s) -> m.put(k, s.units.size()));
        return m;
    }

    // ------------------------------------------------------------------ issues

    public synchronized List<Issue> issues() {
        List<Issue> l = new ArrayList<>();
        sites.values().forEach(s -> l.addAll(s.issues));
        l.sort(Comparator.comparing((Issue i) -> i.status.equals("false-positive") || i.status.equals("fixed")).thenComparing(i -> Finding.rank(i.severity)).thenComparing(i -> !i.status.equals("verified")).thenComparing(i -> -i.ts));
        return l;
    }

    public synchronized Issue issue(String id) {
        for (Site s : sites.values()) for (Issue i : s.issues) if (i.id.equals(id)) return i;
        return null;
    }

    public synchronized Issue update(String id, Consumer<Issue> change) {
        Issue i = issue(id);
        if (i == null) throw new IllegalArgumentException("Unknown issue " + id);
        change.accept(i);
        i.updated = System.currentTimeMillis();
        save(sites.get(i.site));
        return i;
    }

    public synchronized boolean delete(String id) {
        for (Site s : sites.values()) {
            if (s.issues.removeIf(i -> i.id.equals(id))) {
                save(s);
                return true;
            }
        }
        return false;
    }

    /** Deletes everything known about a site, or about all sites. */
    public synchronized void clear(String site) {
        for (String k : new ArrayList<>(sites.keySet())) {
            if (!Text.blank(site) && !k.equals(site)) continue;
            sites.remove(k);
            try {
                folder.delete(name(k));
            } catch (IOException e) {
                log.accept("The audit of " + k + " could not be deleted: " + e.getMessage());
            }
        }
        version.incrementAndGet();
    }

    /** Units and their outcomes plus all issues, for the dashboard. */
    public synchronized ObjectNode view(CodeBase code) {
        ObjectNode o = Json.obj().put("version", version());
        int total = 0, done = 0;
        Map<String, Integer> skipped = new TreeMap<>(), verdicts = new TreeMap<>();
        var us = o.putArray("units");
        for (CodeUnits.Unit u : CodeUnits.of(code, f -> !Boolean.FALSE.equals(f.inScope))) {
            Result r = result(site(u.origin(), code.folder()), u.id());
            if (u.skip() != null && r == null) {
                skipped.merge(u.skip(), 1, Integer::sum);
                continue;
            }
            total++;
            if (r != null) {
                done++;
                verdicts.merge(r.verdict, 1, Integer::sum);
            }
            if (us.size() >= 3000) continue;
            ObjectNode n = us.addObject().put("id", u.id()).put("fileId", u.fileId()).put("file", u.file()).put("name", u.name()).put("line", u.line()).put("column", u.column()).put("endLine", u.endLine()).put("size", u.size());
            if (r != null) n.put("verdict", r.verdict).put("note", r.note).put("model", r.model).put("ts", r.ts);
        }
        o.put("total", total).put("audited", done);
        o.set("skipped", Json.valueToTree(skipped));
        o.set("verdicts", Json.valueToTree(verdicts));
        var is = o.putArray("issues");
        for (Issue i : issues()) {
            JsonNode n = Json.valueToTree(i);
            ((ObjectNode) n).remove(List.of("request", "response", "view", "example"));
            is.add(n);
        }
        return o;
    }
}
