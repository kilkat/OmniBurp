package com.omniburp.project;

import com.omniburp.OmniBurpCore;
import com.omniburp.collect.ObservedExchange;
import com.omniburp.model.Endpoint;
import com.omniburp.net.JdkHttpSender;
import com.omniburp.scan.ScanJob;
import com.omniburp.settings.SettingsStore;
import com.omniburp.util.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Project folders: what goes where, and what happens to it. */
class ProjectsTest {
    @TempDir
    Path dir;
    private final List<String> log = new ArrayList<>();
    private final List<OmniBurpCore> cores = new ArrayList<>();
    private OmniBurpCore core;

    /** A Burp project file. */
    private static final class Burp implements HostProject {
        final String name;
        final Map<String, String> values = new HashMap<>();

        Burp(String name) {
            this.name = name;
        }

        @Override
        public String name() {
            return name;
        }

        @Override
        public String get(String key) {
            return values.get(key);
        }

        @Override
        public void set(String key, String value) {
            values.put(key, value);
        }
    }

    private OmniBurpCore start(HostProject burp) {
        SettingsStore files = SettingsStore.file(dir.resolve("settings.json"), dir);
        OmniBurpCore c = new OmniBurpCore("dev", new SettingsStore() {
            @Override
            public String load() {
                return files.load();
            }

            @Override
            public void save(String value) {
                files.save(value);
            }

            @Override
            public Path dataDir() {
                return files.dataDir();
            }

            @Override
            public HostProject host() {
                return burp;
            }
        }, new JdkHttpSender(), List::of, log::add);
        cores.add(c);
        return c;
    }

    @BeforeEach
    void setUp() {
        core = start(null);
    }

    @AfterEach
    void tearDown() {
        cores.forEach(OmniBurpCore::stop);
    }

    private void restart() {
        core.stop();
        core = start(null);
    }

    private static ObservedExchange call(String url, long ts) {
        return ObservedExchange.of("GET", url, 200, "{\"id\":7}").header("Cookie", "sid=alice").at(ts);
    }

    private ScanJob scan(String id) {
        ScanJob j = new ScanJob();
        j.id = id;
        j.label = "1 checks";
        ScanJob.CheckRun r = new ScanJob.CheckRun();
        r.id = r.name = "cors";
        r.status = "running";
        r.endpointIds = List.of("e1", "e2");
        j.checks.add(r);
        core.scans.store.add(j);
        j.status = "running";
        return j;
    }

    private void done(ScanJob j) {
        j.requests.set(12);
        j.addFinding(com.omniburp.scan.Finding.of("high", "Any origin is allowed"));
        j.checks.get(0).status = j.status = "done";
        core.scans.store.finish(j);
    }

    private Path folder(String id) {
        return Path.of(core.projects.view(id).path("path").asText());
    }

    private List<String> endpoints() {
        return core.repo.endpoints().stream().map(e -> e.path).toList();
    }

    @Test
    void trafficComesBackAfterARestart() throws Exception {
        long t = System.currentTimeMillis();
        core.repo.record(call("https://shop.test/api/orders/7?user=8", t));
        core.repo.record(call("https://shop.test/api/orders/9?user=8", t + 5));
        String id = core.repo.endpoints().get(0).id;
        long exchanges = core.repo.stats().path("exchanges").asLong();
        restart();
        Endpoint e = core.repo.get(id);
        assertEquals(2, e.hits);
        assertEquals(2, e.samples.size());
        assertTrue(e.latest().request.contains("sid=alice"), "a saved request can be sent again");
        assertTrue(e.params.values().stream().anyMatch(p -> p.name.equals("user") && p.examples.contains("8")));
        assertEquals(exchanges, core.repo.stats().path("exchanges").asLong());
        assertEquals(2, core.repo.calls().size(), "the flow graph too");

        // Burp's history holds the same messages: they are not counted twice, later ones are
        ObservedExchange same = call("https://shop.test/api/orders/7?user=8", t + 3), later = call("https://shop.test/api/orders/7?user=8", t + 60_000);
        same.imported = later.imported = true;
        core.repo.record(same);
        assertEquals(2, core.repo.get(id).hits);
        core.repo.record(later);
        assertEquals(3, core.repo.get(id).hits);

        core.repo.clear();
        restart();
        assertEquals(List.of(), endpoints(), "deleted traffic stays deleted");
        try (Stream<Path> l = Files.walk(folder(core.projects.active().id).resolve("traffic/endpoints"))) {
            assertEquals(0, l.filter(Files::isRegularFile).count());
        }
    }

    @Test
    void projectsAreKeptApart() throws Exception {
        String first = core.projects.active().id;
        core.repo.record(call("https://a.test/a", 1000));
        done(scan("scan-a"));
        String second = core.projects.create("고객사 B: 2026/12 <웹>", "담당 홍보팀").id;
        assertEquals("고객사 B_ 2026_12 _웹_", folder(second).getFileName().toString(), "a name that every system accepts as a folder");
        assertEquals(List.of(), endpoints());
        assertEquals(0, core.scans.store.size());
        core.repo.record(call("https://b.test/b", 2000));
        assertThrows(IllegalArgumentException.class, () -> core.projects.create("고객사 b: 2026/12 <웹>", ""), "names are unique");

        core.projects.open(first);
        assertEquals(List.of("/a"), endpoints());
        assertNotNull(core.scans.get("scan-a"));
        restart();
        assertEquals(first, core.projects.active().id, "the one that was open last");
        core.projects.open(second);
        assertEquals(List.of("/b"), endpoints());
        assertEquals("담당 홍보팀", core.projects.active().note);
        assertEquals(1, core.projects.view(first).path("folders").get(3).path("count").asInt(), "a closed project shows what is in it");
        assertEquals("a.test", core.projects.view(first).path("folders").get(0).path("items").get(0).path("name").asText());

        Path old = folder(second);
        core.projects.edit(second, "Customer B", null);
        core.repo.record(call("https://b.test/c", 3000));
        core.projects.flush();
        assertFalse(Files.exists(old), "the folder is renamed with the project");
        assertEquals("Customer B", folder(second).getFileName().toString());
        try (Stream<Path> l = Files.list(folder(second).resolve("traffic/endpoints"))) {
            assertEquals(2, l.count(), "and is still the one that is written to");
        }

        Path gone = folder(second), kept = folder(first);
        core.projects.delete(second);
        assertEquals(first, core.projects.active().id);
        assertFalse(Files.exists(gone));
        assertTrue(Files.exists(kept.resolve("scans/scan-a.json")), "nothing else is deleted");
        core.projects.delete(first);
        assertFalse(Files.exists(kept));
        assertNotEquals(first, core.projects.active().id, "there is always an open project");
        assertEquals(0, core.scans.store.size());
    }

    @Test
    void resultsStayUntilTheyAreDeleted() throws Exception {
        for (int i = 0; i < 45; i++) done(scan("scan-" + i));
        ScanJob cut = scan("scan-cut");
        core.projects.flush();
        assertThrows(IllegalStateException.class, () -> core.projects.create("Other", ""), "a running scan would end in the wrong project");
        assertFalse(core.scans.store.delete("scan-cut"), "and cannot be deleted");

        for (int i = 45; i < 50; i++) done(scan("scan-" + i));
        assertTrue(core.scans.summaries(3).findValuesAsText("id").contains("scan-cut"), "what runs is always listed");
        for (int i = 45; i < 50; i++) assertTrue(core.scans.store.delete("scan-" + i));

        // Burp crashed: nothing was closed properly
        Path scans = folder(core.projects.active().id).resolve("scans");
        core.projects.release();
        core = start(null);
        assertEquals(46, core.scans.summaries(0).size(), "nothing is dropped, however many there are");
        assertEquals(10, core.scans.summaries(10).size());
        assertEquals("scan-cut", core.scans.summaries(1).get(0).path("id").asText(), "newest first");
        ScanJob j = core.scans.get("scan-cut");
        assertEquals("cancelled", j.status);
        assertEquals("cancelled", j.checks.get(0).status);
        assertEquals(List.of(ResultStore.INTERRUPTED), j.warnings);

        j = core.scans.get("scan-3");
        assertEquals(12, j.requests.get());
        assertEquals("Any origin is allowed", j.finding("f1").title);
        assertEquals(List.of("e1", "e2"), j.checks.get(0).endpointIds, "reports need to know what was covered");

        assertTrue(core.scans.store.delete("scan-3"));
        assertNull(core.scans.get("scan-3"));
        assertFalse(Files.exists(scans.resolve("scan-3.json")));
        Files.writeString(scans.resolve("scan-broken.json"), "{\"summary\":{\"id\":");
        Files.writeString(scans.resolve("scan-other.json"), "{\"summary\":{\"id\":\"../../x\"},\"data\":{}}");
        restart();
        assertEquals(45, core.scans.summaries(0).size(), "a damaged file does not hide the others");
        assertEquals(45, core.scans.store.clear());
        restart();
        assertEquals(0, core.scans.store.size());
        assertTrue(Files.exists(scans.resolve("scan-broken.json")), "what cannot be read is left alone");
    }

    @Test
    void everyBurpProjectFileHasItsOwn() {
        core.repo.record(call("https://a.test/a", 1000));
        core.stop();
        Burp acme = new Burp("ACME 2026"), other = new Burp("Other");
        core = start(acme);
        String id = core.projects.active().id;
        assertEquals("ACME 2026", core.projects.active().name);
        assertEquals(List.of(), endpoints());
        core.repo.record(call("https://acme.test/x", 5000));
        core.stop();
        assertEquals("5000", acme.get("until"), "older history need not be read again");
        core = start(other);
        assertEquals("Other", core.projects.active().name);
        core.stop();
        core = start(acme);
        assertEquals(id, core.projects.active().id);
        assertEquals(List.of("/x"), endpoints());
        core.projects.delete(id);
        core.stop();
        acme.set("project", id);
        core = start(acme);
        assertEquals("ACME 2026", core.projects.active().name);
        assertNull(acme.get("until"), "the project was deleted: its history is read again");
        core.stop();
        core = start(new Burp(null));
        assertEquals("ACME 2026", core.projects.active().name, "a temporary project continues where the operator was");
    }

    @Test
    void twoBurpWindowsDoNotShareAProject() throws Exception {
        String first = core.projects.active().id;
        done(scan("scan-a"));
        OmniBurpCore other = start(null);
        String second = other.projects.active().id;
        assertNotEquals(first, second);
        assertEquals("Default project (2)", other.projects.active().name);
        assertEquals(0, other.scans.store.size());
        assertThrows(IllegalStateException.class, () -> other.projects.open(first));
        assertThrows(IllegalStateException.class, () -> other.projects.delete(first));
        assertThrows(IllegalStateException.class, () -> other.projects.edit(first, "Mine", null));
        assertEquals(second, other.projects.active().id, "a refused switch changes nothing");
        assertEquals(1, core.scans.store.size());

        assertEquals(2, core.projects.list().path("items").size(), "each window lists the projects of the other");
        core.projects.edit(first, "Customer A", null);
        assertTrue(other.projects.list().path("items").findValuesAsText("name").contains("Customer A"));
        core.stop();
        other.projects.open(first);
        assertNotNull(other.scans.get("scan-a"));

        // folders may be copied and deleted with the file manager as well
        Path a = Path.of(other.projects.view(first).path("path").asText());
        Files.createDirectories(a.resolveSibling("Copy").resolve("scans"));
        Files.copy(a.resolve("project.json"), a.resolveSibling("Copy").resolve("project.json"));
        Folder.deleteTree(Path.of(other.projects.view(second).path("path").asText()));
        assertEquals(List.of("Customer A", "Copy"), other.projects.list().path("items").findValuesAsText("name").stream().filter(n -> !n.contains(".test")).toList());
    }

    @Test
    void entriesOfTheReportBelongToTheProject() {
        String first = core.projects.active().id;
        core.projects.report(first, Json.obj().put("title", "Report A"));
        core.projects.create("B", "");
        assertNull(core.projects.report());
        assertThrows(IllegalStateException.class, () -> core.projects.report(first, Json.obj()), "a page of the other project was still open");
        core.projects.open(first);
        restart();
        assertEquals("Report A", core.projects.report().path("title").asText());
    }

    @Test
    void auditsOfEarlierVersionsAreTakenOver() throws Exception {
        cores.clear();
        core.stop();
        Folder.deleteTree(dir.resolve("projects"));
        Files.createDirectories(dir.resolve("audits"));
        Files.writeString(dir.resolve("audits/a.test-1.json"), "{\"site\":\"http://a.test\",\"units\":{\"u1\":{\"unit\":\"u1\",\"verdict\":\"clean\"}},\"issues\":[]}");
        core = start(null);
        assertEquals("clean", core.audits.result("http://a.test", "u1").verdict);
        assertFalse(Files.exists(dir.resolve("audits")));
        restart();
        assertEquals("clean", core.audits.result("http://a.test", "u1").verdict);
    }

    @Test
    void aDamagedDescriptionDoesNotLoseTheProject() throws Exception {
        done(scan("scan-a"));
        Path p = folder(core.projects.active().id);
        core.stop();
        Files.writeString(p.resolve("project.json"), "{");
        core = start(null);
        assertEquals("Default project", core.projects.active().name);
        assertNotNull(core.scans.get("scan-a"));
        assertEquals(1, core.projects.list().path("items").size());
    }

    @Test
    void namesMakeSafeFolders() {
        for (String n : List.of("..", "../../x", "CON", "a/b\\c", ".hidden", "trailing. ", "x".repeat(80))) {
            String id = core.projects.create(n, "").id;
            Path f = folder(id);
            assertEquals(dir.resolve("projects"), f.getParent(), n);
            assertTrue(Files.isRegularFile(f.resolve("project.json")), f.toString());
        }
        assertThrows(IllegalArgumentException.class, () -> core.projects.create("  ", ""));
        assertThrows(IllegalArgumentException.class, () -> core.projects.create("x".repeat(81), ""));
    }

    @Test
    void withoutAFolderThereIsOneProjectInMemory() {
        OmniBurpCore c = new OmniBurpCore("dev", SettingsStore.memory(), new JdkHttpSender(), List::of, log::add);
        cores.add(c);
        assertFalse(c.projects.list().path("saved").asBoolean(true));
        assertThrows(IllegalStateException.class, () -> c.projects.create("x", ""));
        c.projects.flush();
        assertNotNull(Json.write(c.projects.view(c.projects.active().id)));
    }
}
