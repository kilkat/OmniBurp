package com.omniburp.tools;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.omniburp.util.Json;
import com.omniburp.util.Text;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** Runs ToolJobs on a bounded pool and keeps their history. */
public class ToolJobManager {
    /** Work performed for a job. Throwing marks the job failed. */
    public interface Work {
        void run(ToolJob job) throws Exception;
    }

    private static final int MAX_JOBS = 50;
    private final Map<String, ToolJob> jobs = Collections.synchronizedMap(new LinkedHashMap<>());
    private final ExecutorService pool;

    public ToolJobManager(String name, int parallel) {
        AtomicInteger n = new AtomicInteger();
        pool = Executors.newFixedThreadPool(parallel, r -> {
            Thread t = new Thread(r, "omniburp-" + name + "-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    public ToolJob submit(String tool, String label, Work work) {
        ToolJob job = new ToolJob();
        job.id = tool + "-" + Text.randomToken(4);
        job.tool = tool;
        job.label = label;
        synchronized (jobs) {
            jobs.put(job.id, job);
            while (jobs.size() > MAX_JOBS) {
                String oldest = null;
                for (var e : jobs.entrySet()) {
                    if (e.getValue().finished()) {
                        oldest = e.getKey();
                        break;
                    }
                }
                if (oldest == null) break;
                jobs.remove(oldest);
            }
        }
        pool.submit(() -> {
            if (job.cancelled) {
                job.status = "cancelled";
                return;
            }
            job.status = "running";
            job.startedAt = System.currentTimeMillis();
            try {
                work.run(job);
                if (job.cancelled) job.status = "cancelled";
                else if (!job.status.equals("failed")) job.status = "done";
            } catch (Throwable t) {
                job.status = job.cancelled ? "cancelled" : "failed";
                job.error = t.getClass().getSimpleName() + ": " + t.getMessage();
            } finally {
                job.finishedAt = System.currentTimeMillis();
                job.process = null;
            }
        });
        return job;
    }

    public ToolJob get(String id) {
        return jobs.get(id);
    }

    public List<ToolJob> list() {
        synchronized (jobs) {
            List<ToolJob> l = new ArrayList<>(jobs.values());
            Collections.reverse(l);
            return l;
        }
    }

    public ArrayNode summaries() {
        ArrayNode a = Json.arr();
        for (ToolJob j : list()) a.add(j.summary());
        return a;
    }

    public boolean cancel(String id) {
        ToolJob j = jobs.get(id);
        if (j == null) return false;
        j.cancelled = true;
        Procs.kill(j.process);
        if (j.status.equals("queued")) j.status = "cancelled";
        return true;
    }

    public void clearFinished() {
        synchronized (jobs) {
            jobs.values().removeIf(ToolJob::finished);
        }
    }

    public void shutdown() {
        for (ToolJob j : list()) {
            j.cancelled = true;
            Procs.kill(j.process);
        }
        pool.shutdownNow();
    }
}
