package com.omniburp.net;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Remembers which request each callback host was used in. Callbacks can arrive long after the request (a job that runs at night, a
 * log viewer opened by an employee), so hosts are watched for hours after the test that used them has finished.
 */
public final class OobTracker {
    private static final int MAX_HOSTS = 20_000;
    private static final long WATCH_MS = 12 * 3600_000L;

    private record Entry(Consumer<OobService.Interaction> listener, long ts) {}

    private final Supplier<OobService> service;
    private final Map<String, Entry> hosts = new LinkedHashMap<>();
    private final Map<String, List<OobService.Interaction>> seen = new HashMap<>();
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "omniburp-oob");
        t.setDaemon(true);
        return t;
    });

    public OobTracker(Supplier<OobService> service) {
        this.service = service;
        timer.scheduleWithFixedDelay(() -> {
            boolean waiting;
            synchronized (hosts) {
                waiting = hosts.values().stream().anyMatch(e -> e.ts > System.currentTimeMillis() - WATCH_MS);
            }
            if (waiting) poll();
        }, 20, 20, TimeUnit.SECONDS);
    }

    public String unavailable() {
        return service.get().unavailable();
    }

    /** Hands out a host; {@code listener} is told about its first interaction of each type. */
    public String host(Consumer<OobService.Interaction> listener) {
        String h = service.get().newHost();
        synchronized (hosts) {
            hosts.put(h, new Entry(listener, System.currentTimeMillis()));
            var it = hosts.keySet().iterator();
            while (hosts.size() > MAX_HOSTS && it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        return h;
    }

    /** Fetches interactions now and tells the listeners. */
    public synchronized void poll() {
        List<OobService.Interaction> l;
        try {
            l = service.get().poll();
        } catch (RuntimeException e) {
            return;   // Collaborator server unreachable; the next poll returns what was missed
        }
        for (OobService.Interaction i : l) {
            Entry e;
            synchronized (hosts) {
                e = hosts.get(i.host());
                if (e == null) continue;
                List<OobService.Interaction> known = seen.computeIfAbsent(i.host(), k -> new ArrayList<>());
                boolean first = known.stream().noneMatch(x -> x.type().equals(i.type()));
                if (known.size() < 50) known.add(i);
                if (!first) continue;
            }
            e.listener.accept(i);
        }
    }

    /** Interactions a host has received so far. */
    public List<OobService.Interaction> interactions(String host) {
        synchronized (hosts) {
            return List.copyOf(seen.getOrDefault(host, List.of()));
        }
    }

    public void shutdown() {
        timer.shutdownNow();
    }
}
