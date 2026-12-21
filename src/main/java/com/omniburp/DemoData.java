package com.omniburp;

import com.omniburp.collect.ApiRepository;
import com.omniburp.collect.ObservedExchange;

/** Synthetic traffic for the DevServer so every view has something to render. */
public final class DemoData {
    private DemoData() {}

    public static void seed(ApiRepository repo, String base) {
        long t = System.currentTimeMillis() - 600_000;
        String alice = "session=alice-7f3a9c; theme=dark";
        String bob = "session=bob-91be22";
        String adminTok = "Bearer eyJhbGciOiJIUzI1NiJ9.YWRtaW4.c2ln";
        String page = base + "/app/dashboard";

        repo.record(ObservedExchange.of("GET", page, 200, "<html><body>dashboard</body></html>")
                .header("Cookie", alice).header("Sec-Fetch-Dest", "document").at(t));
        repo.record(json("GET", base + "/api/v1/me", 200, "{\"id\":1001,\"name\":\"alice\",\"email\":\"alice@example.test\",\"role\":\"user\"}", alice, page, t + 100));
        repo.record(json("GET", base + "/api/v1/users/1001", 200, "{\"id\":1001,\"name\":\"alice\",\"orders\":[{\"id\":5001,\"total\":12.5}]}", alice, page, t + 300));
        repo.record(json("GET", base + "/api/v1/users/1001/orders?page=1&size=20", 200, "[{\"id\":5001,\"total\":12.5,\"status\":\"paid\"}]", alice, page, t + 600));
        repo.record(json("GET", base + "/api/v1/orders/5001", 200, "{\"id\":5001,\"userId\":1001,\"items\":[{\"sku\":\"A-1\",\"qty\":1}]}", alice, base + "/app/orders", t + 2000));
        repo.record(json("POST", base + "/api/v1/orders", 201, "{\"id\":5002,\"status\":\"created\"}", alice, base + "/app/orders", t + 4000)
                .body("application/json", "{\"items\":[{\"sku\":\"A-1\",\"qty\":2}],\"couponCode\":\"WELCOME\",\"shipping\":{\"zip\":\"06236\"}}"));
        repo.record(json("GET", base + "/api/v1/search?q=shoes&sort=price&uid=1001", 200, "{\"results\":[],\"total\":0}", alice, page, t + 5000));
        repo.record(json("GET", base + "/api/v1/me", 200, "{\"id\":1002,\"name\":\"bob\",\"role\":\"user\"}", bob, page, t + 7000));
        repo.record(json("GET", base + "/api/v1/users/1002", 200, "{\"id\":1002,\"name\":\"bob\",\"orders\":[]}", bob, page, t + 7300));
        repo.record(json("GET", base + "/api/v1/users/1002/orders?page=1&size=20", 200, "[]", bob, page, t + 7600));
        repo.record(json("PUT", base + "/api/v1/users/1002/profile", 200, "{\"ok\":true}", bob, base + "/app/profile", t + 9000)
                .body("application/x-www-form-urlencoded", "nickname=bobby&bio=hello&avatarId=77"));
        repo.record(ObservedExchange.of("GET", base + "/api/v1/admin/users?role=admin", 200, "{\"users\":[{\"id\":1,\"name\":\"root\"}]}")
                .header("Authorization", adminTok).header("Referer", base + "/admin").header("Accept", "application/json").at(t + 11000));
        repo.record(ObservedExchange.of("DELETE", base + "/api/v1/admin/users/1002", 204, "")
                .header("Authorization", adminTok).header("Referer", base + "/admin").at(t + 12000));
        repo.record(ObservedExchange.of("GET", base + "/api/v1/products/sku-7781a2b3c4", 200, "{\"sku\":\"sku-7781a2b3c4\",\"price\":30}")
                .header("Accept", "application/json").at(t + 13000));
        repo.record(ObservedExchange.of("GET", base + "/api/v1/products?category=shoes&limit=10", 200, "[{\"sku\":\"sku-7781a2b3c4\"}]")
                .header("Accept", "application/json").header("Referer", base + "/app/shop").at(t + 13500));
        repo.record(ObservedExchange.of("GET", base + "/api/v1/internal/debug/config", 500, "{\"error\":\"NullPointerException\"}")
                .header("Accept", "application/json").header("Cookie", alice).at(t + 15000));
        repo.record(ObservedExchange.of("POST", base + "/api/v1/auth/login", 200, "{\"token\":\"abc\",\"userId\":1001}")
                .header("Accept", "application/json").header("Referer", base + "/login")
                .body("application/json", "{\"username\":\"alice\",\"password\":\"secret\"}").at(t + 16000));
        repo.record(ObservedExchange.of("GET", "https://cdn.analytics-partner.test/v2/collect?tid=UA-1&cid=998877", 200, "{\"ok\":1}")
                .header("Referer", page).header("Accept", "application/json").at(t + 17000));
        repo.record(ObservedExchange.of("GET", "https://api.payments-gw.test/v1/merchants/m_123456789/status", 200, "{\"status\":\"active\"}")
                .header("Authorization", "Bearer pk_test_123").header("Referer", base + "/app/checkout").at(t + 18000));
        for (int i = 0; i < 6; i++) {
            repo.record(json("GET", base + "/api/v1/notifications?since=" + (1700000000 + i), 200, "{\"items\":[]}", alice, page, t + 20000 + i * 900));
        }
    }

    private static ObservedExchange json(String method, String url, int status, String body, String cookie, String referer, long ts) {
        return ObservedExchange.of(method, url, status, body)
                .header("Cookie", cookie)
                .header("Referer", referer)
                .header("Accept", "application/json")
                .header("X-Client-Version", "web-4.2.0")
                .at(ts);
    }
}
