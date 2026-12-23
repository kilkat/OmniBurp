package com.omniburp.scan.checks;

import com.omniburp.model.Endpoint;
import com.omniburp.net.RawRequest;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Limits that hold for one request at a time but not for several at once: coupons, votes, withdrawals, one-time codes. */
public final class RaceCheck implements ScanCheck {
    @Override
    public String id() {
        return "race";
    }

    @Override
    public String name() {
        return "Race condition";
    }

    @Override
    public String category() {
        return "Business logic";
    }

    @Override
    public String description() {
        return "Sends the captured state-changing request several times at the same moment, then once more. A limit exists if the last one is refused; it can be raced if more than one of the first got through. "
                + "The action is really carried out, so pick endpoints where that is acceptable.";
    }

    @Override
    public boolean optIn() {
        return true;
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(OptionSpec.number("parallel", "Requests at once", 15, null));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return !ep.webSocket() && ep.flags.contains("state-changing") && !ep.method.equals("DELETE");
    }

    /** Sends copies of one request at the same moment. */
    public static List<Exchange> burst(int n, java.util.function.Supplier<Exchange> send) throws InterruptedException {
        List<Exchange> out = java.util.Collections.synchronizedList(new ArrayList<>());
        CountDownLatch ready = new CountDownLatch(n), go = new CountDownLatch(1), done = new CountDownLatch(n);
        for (int i = 0; i < n; i++) {
            Thread t = new Thread(() -> {
                ready.countDown();
                try {
                    go.await();
                    out.add(send.get());
                } catch (InterruptedException ignored) {
                    // stopped
                } finally {
                    done.countDown();
                }
            }, "omniburp-race");
            t.setDaemon(true);
            t.start();
        }
        ready.await();
        go.countDown();
        done.await(60, TimeUnit.SECONDS);
        return List.copyOf(out);
    }

    @Override
    public void run(ScanContext ctx) throws Exception {
        int n = ctx.optInt("parallel", 15, 2, 50);
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            RawRequest r = RawRequest.parse(ep.latest().request);
            List<Exchange> all = burst(n, () -> ctx.send(ep, r)).stream().filter(Exchange::ok).toList();
            Exchange after = ctx.send(ep, r), last = ctx.send(ep, r);
            if (all.isEmpty() || !after.ok() || !last.ok()) continue;
            // refused now, twice: that is what "too late" looks like
            boolean stable = after.status() == last.status() && Probes.similarity(after, last) > 0.95;
            List<Exchange> through = all.stream().filter(x -> x.success() && (x.status() != last.status() || Probes.similarity(x, last) < 0.9)).toList();
            ctx.log(ep.method + " " + ep.path + ": " + through.size() + " of " + all.size() + " simultaneous requests differ from a later one (" + last.status() + ")");
            if (stable && through.size() > 1) {
                ctx.finding(Finding.of("medium", "Race condition: a limit was passed " + through.size() + " times").endpoint(ep).at("request", n + " identical requests at once").confidence("tentative")
                        .evidence(through.size() + " of " + all.size() + " simultaneous requests succeeded; the same request afterwards is answered with " + last.status())
                        .detail("Later requests are refused, so there is a limit, but simultaneous requests passed it together. Check the resulting state (balance, uses, votes) to prove the effect.")
                        .remediation("Check and update in one atomic step: a database constraint, a conditional update, or a lock.").exchange(through.get(1)));
            }
            ctx.progress();
        }
    }
}
