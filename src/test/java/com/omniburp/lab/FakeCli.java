package com.omniburp.lab;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.tools.ToolLocator;
import com.omniburp.util.Json;

import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Stands in for the {@code claude} and {@code codex} binaries: accepts their command lines, connects to the MCP server they were
 * given exactly as they would, plays a short scripted "model" and prints events in each CLI's own format. The script is chosen by
 * the model name.
 */
public final class FakeCli {
    private static final PrintStream OUT = new PrintStream(System.out, true, StandardCharsets.UTF_8);
    private static boolean claude;
    private static String url;
    private static String auth;
    private static int id;

    private FakeCli() {}

    /** Writes an executable wrapper so it can be configured as the CLI's path. */
    public static Path install(Path dir) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", ToolLocator.WINDOWS ? "java.exe" : "java").toString();
        String cp = System.getProperty("java.class.path");
        String flags = "-XX:TieredStopAtLevel=1 -Xshare:auto";
        Path p = dir.resolve(ToolLocator.WINDOWS ? "fakecli.cmd" : "fakecli");
        // the class path is too long for a cmd.exe line, so it goes into an argument file
        Path args = dir.resolve("cp.args");
        Files.writeString(args, "-cp \"" + cp.replace("\\", "\\\\") + "\"");
        Files.writeString(p, ToolLocator.WINDOWS ? "@\"" + java + "\" " + flags + " @\"" + args + "\" com.omniburp.lab.FakeCli %*\r\n"
                : "#!/bin/sh\nexec \"" + java + "\" " + flags + " @\"" + args + "\" com.omniburp.lab.FakeCli \"$@\"\n");
        p.toFile().setExecutable(true);
        return p;
    }

    private static String opt(List<String> a, String name) {
        int i = a.indexOf(name);
        return i < 0 ? null : a.get(i + 1);
    }

    private static JsonNode call(String method, ObjectNode params) throws Exception {
        ObjectNode r = Json.obj().put("jsonrpc", "2.0").put("id", ++id).put("method", method);
        r.set("params", params);
        HttpResponse<String> resp = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url)).header("Authorization", auth)
                .header("Content-Type", "application/json").header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(Json.write(r))).build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) throw new IllegalStateException("MCP HTTP " + resp.statusCode());
        return Json.tree(resp.body()).path("result");
    }

    private static JsonNode tool(String name, String args) throws Exception {
        ObjectNode p = Json.obj().put("name", name);
        p.set("arguments", Json.tree(args));
        JsonNode r = call("tools/call", p);
        String text = r.path("content").get(0).path("text").asText();
        if (r.path("isError").asBoolean()) throw new IllegalStateException(name + ": " + text);
        return Json.tree(text);
    }

    private static void say(String text) {
        ObjectNode e = Json.obj();
        if (claude) {
            e.put("type", "assistant").putObject("message").putArray("content").addObject().put("type", "text").put("text", text);
        } else {
            e.put("type", "item.completed").putObject("item").put("type", "agent_message").put("text", text);
        }
        OUT.println(Json.write(e));
    }

    private static void finish(String text, String error) {
        ObjectNode e = Json.obj();
        if (claude) {
            e.put("type", "result").put("subtype", "success").put("is_error", error != null).put("result", error != null ? error : text)
                    .put("total_cost_usd", 0.12).put("num_turns", 7).putObject("usage").put("input_tokens", 1000).put("output_tokens", 200);
        } else if (error != null) {
            e.put("type", "turn.failed").putObject("error").put("message", error);
        } else {
            say(text);
            e.put("type", "turn.completed").putObject("usage").put("input_tokens", 1000).put("output_tokens", 200);
        }
        OUT.println(Json.write(e));
        if (error != null) System.exit(1);
    }

    public static void main(String[] argv) throws Exception {
        List<String> a = List.of(argv);
        if (a.contains("--version")) {
            OUT.println("9.9.9 (fake)");
            return;
        }
        if (a.contains("status")) {
            OUT.println(a.contains("--json") ? "{\"loggedIn\":true,\"authMethod\":\"claude.ai\",\"apiProvider\":\"firstParty\",\"email\":\"someone@example.test\",\"subscriptionType\":\"max\"}" : "Logged in using ChatGPT");
            return;
        }
        claude = a.contains("-p");
        String model = opt(a, claude ? "--model" : "-m");
        String token = System.getenv("OMNIBURP_MCP_TOKEN");
        if (claude) {
            // no built-in tools and none of the user's settings: both options carry an empty argument
            if (!"".equals(opt(a, "--tools")) || !"".equals(opt(a, "--setting-sources")) || !a.contains("--strict-mcp-config")) throw new IllegalStateException("unsafe command line " + a);
            JsonNode s = Json.tree(Files.readString(Path.of(opt(a, "--mcp-config")))).path("mcpServers").path("omniburp");
            url = s.path("url").asText();
            auth = s.path("headers").path("Authorization").asText().replace("${OMNIBURP_MCP_TOKEN}", token);
        } else {
            if (!a.contains("features.shell_tool=false") || !"read-only".equals(opt(a, "-s")) || !a.contains("--ignore-user-config")) throw new IllegalStateException("unsafe command line " + a);
            for (String x : a) if (x.startsWith("mcp_servers.omniburp.url=")) url = x.substring(x.indexOf('=') + 1);
            auth = "Bearer " + token;
        }
        for (String k : System.getenv().keySet()) if (k.equals("CLAUDECODE")) throw new IllegalStateException("inherited the surrounding session");
        String prompt = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        if (!prompt.contains("TARGETS")) throw new IllegalStateException("no prompt");

        if ("daybreak_blue".equals(opt(a, "--cyber-access-program")) && model.equals("fake-no-program")) {
            // the real CLI repeats this for a long time before it gives up
            for (int i = 2; i < 400; i++) {
                OUT.println("{\"type\":\"error\",\"message\":\"Reconnecting... " + i + "/5 (unexpected status 403 Forbidden: Daybreak isn't available for this model. Turn off Daybreak or choose another model.)\"}");
                Thread.sleep(100);
            }
        }
        switch (model) {
            case "fake-no-access" -> finish(null, claude ? "There's an issue with the selected model (fake-no-access). It may not exist or you may not have access to it."
                    : "The 'fake-no-access' model is not supported when using Codex with a ChatGPT account.");
            case "fake-refused" -> finish(null, "API Error: Claude's cyber safeguards flagged this request.");
            case "fake-signed-out" -> finish(null, "Not logged in · Please run /login");
            case "fake-hang" -> {
                say("thinking");
                Thread.sleep(120_000);
            }
            case "fake-greedy" -> {
                String ids = Json.write(Json.valueToTree(tool("list_endpoints", "{\"kind\":\"websocket\"}").path("endpoints").findValuesAsText("id")));
                JsonNode s = tool("run_checks", "{\"endpoint_ids\":" + ids + ",\"checks\":[\"sqli\",\"ssti\"]}");
                finish("scan " + s.path("status").asText(), null);
            }
            case "fake-audit", "fake-audit-lazy" -> audit(prompt, model);
            case "fake-limit", "fake-limit-late", "fake-limit-vague", "fake-credits" -> limited(prompt, model);
            case "fake-limit-waiting" -> {
                // reports the limit and stays, as an interactive session would
                OUT.println("{\"type\":\"rate_limit_event\",\"rate_limit_info\":{\"status\":\"rejected\",\"resetsAt\":" + (System.currentTimeMillis() / 1000 + 3600) + "}}");
                Thread.sleep(120_000);
            }
            case "fake-advise" -> advise(prompt);
            case "fake-confirm" -> confirm();
            case "fake-idle" -> finish("I cannot help with that.", null);
            default -> attack(prompt, a);
        }
    }

    private static List<String> toolNames() throws Exception {
        return call("tools/list", Json.obj()).path("tools").findValuesAsText("name");
    }

    /** Reaches its usage limit in the middle of the work; continued, it does the rest. */
    private static void limited(String prompt, String model) throws Exception {
        if (prompt.contains("PROGRESS SO FAR")) {
            if (toolNames().contains("next_units")) audit(prompt, model);
            else finish("continued · plan=" + prompt.contains("Plan: look around (done)") + " · note=" + prompt.contains("Your last note: found the search"), null);
            return;
        }
        long at = System.currentTimeMillis() / 1000 + (model.equals("fake-limit-late") ? 3600 : 0);
        if (toolNames().contains("next_units")) {
            // two units in hand, one of them finished
            JsonNode u = tool("next_units", "{\"count\":2}").path("units").get(0);
            tool("submit_unit", Json.write(Json.obj().put("unit_id", u.path("unit_id").asText()).put("verdict", "clean").put("note", "before the limit")));
        } else {
            tool("set_plan", "{\"steps\":[{\"title\":\"look around\",\"status\":\"done\"},{\"title\":\"go on\",\"status\":\"pending\"}]}");
            say("found the search");
        }
        if (model.equals("fake-credits")) finish(null, claude ? "Credit balance is too low" : "Your workspace is out of credits. Add credits to continue.");
        if (claude && !model.endsWith("vague")) OUT.println("{\"type\":\"rate_limit_event\",\"rate_limit_info\":{\"status\":\"rejected\",\"rateLimitType\":\"five_hour\",\"resetsAt\":" + at + "}}");
        finish(null, claude ? "You've hit your session limit · resets 3pm" : "You\u2019ve hit your usage limit. Try again later.");
    }

    /** Reads every unit it is given; knows the flaws of {@link BountyLab}. */
    private static void audit(String prompt, String model) throws Exception {
        List<String> tools = toolNames();
        if (!tools.contains("next_units") || !tools.contains("submit_unit")) throw new IllegalStateException("tools " + tools);
        boolean sends = tools.contains("send_request");
        int n = 0;
        String sqli = null, origin = "";
        while (true) {
            JsonNode b = tool("next_units", "{\"count\":2}");
            if (b.path("done").asBoolean()) break;
            for (JsonNode u : b.path("units")) {
                n++;
                String code = u.path("code").asText();
                ObjectNode r = Json.obj().put("unit_id", u.path("unit_id").asText()).put("note", "read " + u.path("file").asText());
                var is = Json.arr();
                if (code.contains("innerHTML = 'Hello '")) {
                    is.addObject().put("title", "DOM XSS through the greeting").put("severity", "high").put("confidence", "firm").put("vuln_class", "DOM XSS").put("cwe", "CWE-79").put("line", 999).put("snippet", ".innerHTML = 'Hello ' + name")
                            .put("flow", "location.hash → decodeURIComponent → innerHTML").put("detail", "The name from the URL is written as HTML.").put("payload", "#name=<img src=x onerror=alert(1)>").put("test", "Open /#name=<img src=x onerror=alert(1)>")
                            .set("example", Json.obj().put("kind", "browser").put("url", "/#name=<img src=x onerror=alert(1)>").put("expected", "An alert appears; a safe page shows the text."));
                    is.addObject().put("title", "Any site can run code through postMessage").put("severity", "high").put("vuln_class", "postMessage").put("snippet", "eval(e.data.code)").put("flow", "message event → eval").put("detail", "No origin check.").put("test", "Frame the page and post a message.")
                            .set("example", Json.obj().put("kind", "browser").put("html", "<iframe src=\"http://TARGET/\" onload=\"this.contentWindow.postMessage({type:'run',code:'alert(document.domain)'},'*')\"></iframe>").put("expected", "The alert names the shop."));
                }
                if (code.contains("/api/internal/users?name=")) {
                    is.addObject().put("title", "Unprotected user search").put("severity", "medium").put("vuln_class", "SQL injection").put("snippet", "api('/api/internal/users?name='").put("flow", "name → query").put("detail", "The comment says there is no permission check.")
                            .put("test", "Request the route with a quote").put("route", "GET /api/internal/users").put("impact", "All users can be listed.");
                    try {
                        tool("submit_unit", Json.write(r.deepCopy().put("verdict", "vulnerable").set("issues", is)));
                        throw new AssertionError("an issue without an example was accepted");
                    } catch (IllegalStateException e) {
                        if (!e.getMessage().contains("'example'")) throw e;
                    }
                    ObjectNode x = Json.obj().put("kind", "http").put("expected", "The second answer lists every user.");
                    var rs = x.putArray("requests");
                    rs.addObject().put("label", "normal search").put("method", "GET").put("path", "/api/internal/users?name=alice");
                    rs.addObject().put("label", "with the payload").put("method", "GET").put("path", "/api/internal/users?name=' or '1'='1").set("headers", Json.obj().put("Cookie", "sid=<secret-1>").put("X-Test", "1"));
                    ((ObjectNode) is.get(is.size() - 1)).set("example", x);
                }
                r.put("verdict", is.isEmpty() ? "clean" : "vulnerable").set("issues", is);
                JsonNode s = tool("submit_unit", Json.write(r));
                for (JsonNode i : s.path("issues")) if (i.path("title").asText().startsWith("Unprotected") && i.path("status").asText().equals("open")) {
                    sqli = i.path("issue_id").asText();
                    origin = u.path("file").asText().replaceFirst("^(\\w+://[^/]+).*", "$1");
                }
                if (model.endsWith("lazy")) {
                    finish("enough", null);   // leaves the second unit and all others
                    return;
                }
            }
        }
        if (sends && sqli != null) {
            JsonNode p = tool("probe_route", Json.write(Json.obj().put("origin", origin).put("path", "/api/internal/users?name=alice")));
            if (!p.path("verdict").asText().equals("exists")) throw new IllegalStateException("probe " + p);
            JsonNode x = tool("send_request", Json.write(Json.obj().put("endpoint_id", p.path("endpoint_id").asText()).set("set", Json.obj().put("QUERY:name", "' or '1'='1"))));
            if (!x.path("response").asText().contains("root")) throw new IllegalStateException("not injectable " + x);
            tool("verify_issue", Json.write(Json.obj().put("issue_id", sqli).put("status", "verified").put("note", "The quote changes the query: all users came back.").put("evidence", "root").put("evidence_ref", x.path("ref").asText())));
        }
        finish("session audited " + n + " units · guide=" + prompt.contains("AUDIT GUIDE") + " · rules=" + prompt.contains("PROGRAM RULES"), null);
    }

    /** Reports what a scanner check found, with the scanner's exchange as the proof. */
    private static void confirm() throws Exception {
        String ep = null;
        for (JsonNode e : tool("list_endpoints", "{\"query\":\"/api/me\"}").path("endpoints")) ep = e.path("id").asText();
        JsonNode f = tool("run_checks", "{\"endpoint_ids\":[\"" + ep + "\"],\"checks\":[\"cors\"]}").path("findings").get(0);
        tool("report_finding", Json.write(Json.obj().put("title", "Any site can read the profile").put("severity", "high").put("endpoint_id", ep).put("evidence", "the origin is reflected")
                .put("detail", "**CORS** trusts every origin").put("evidence_ref", f.path("ref").asText())));
        finish("confirmed", null);
    }

    private static void advise(String prompt) throws Exception {
        List<String> tools = toolNames();
        for (String t : List.of("send_request", "smart_fuzz", "run_checks", "probe_route", "oob_payload", "report_finding")) if (tools.contains(t)) throw new IllegalStateException(t + " is offered");
        try {
            tool("send_request", "{\"endpoint_id\":\"x\"}");
            throw new AssertionError("send_request was accepted");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("sends no requests")) throw e;
        }
        int n = 0;
        for (JsonNode e : tool("list_endpoints", "{}").path("endpoints")) {
            if (!e.path("request").asText().contains("/api/orders")) continue;
            String id = e.path("id").asText();
            tool("get_endpoint", "{\"endpoint_id\":\"" + id + "\"}");
            tool("suggest_test", Json.write(Json.obj().put("endpoint_id", id).put("title", "다른 사용자의 주문 조회").put("vuln_class", "IDOR").put("priority", "high").put("why", "user 파라미터가 번호입니다").put("tactic", "1. 번호를 바꿔 보냅니다")
                    .put("expected", "다른 주문이 보이면 취약").put("impact", "주문 정보 노출").set("checks", Json.arr().add("idor"))).replaceFirst("}$", ",\"payloads\":{\"QUERY:user\":[\"8\",\"1\",\"0 or 1=1\"]}}"));
            n++;
        }
        finish("advice " + n, null);
    }

    private static void attack(String prompt, List<String> a) throws Exception {
        JsonNode init = call("initialize", Json.obj().put("protocolVersion", "2025-06-18"));
        if (!init.path("protocolVersion").asText().equals("2025-06-18")) throw new IllegalStateException("version " + init);
        if (call("tools/list", Json.obj()).path("tools").size() < 10) throw new IllegalStateException("tools missing");
        tool("set_plan", "{\"steps\":[{\"title\":\"사용자 조회 확인\",\"status\":\"in_progress\"},{\"title\":\"보고\",\"status\":\"pending\"}]}");
        say("엔드포인트를 확인합니다.");
        JsonNode l = tool("list_endpoints", "{\"query\":\"getuser\",\"kind\":\"websocket\"}");
        String ep = l.path("endpoints").get(0).path("id").asText();
        tool("get_endpoint", "{\"endpoint_id\":\"" + ep + "\"}");
        JsonNode fz = tool("smart_fuzz", "{\"endpoint_id\":\"" + ep + "\",\"points\":[\"BODY:/id\"],\"sets\":[\"sqli\"]}");
        if (fz.path("interesting").asInt() == 0) throw new IllegalStateException("nothing interesting: " + fz);
        JsonNode x = tool("send_request", "{\"endpoint_id\":\"" + ep + "\",\"set\":{\"BODY:/id\":\"1 OR 1=1\"}}");
        tool("report_finding", Json.write(Json.obj().put("title", "WebSocket SQL injection").put("severity", "high").put("endpoint_id", ep)
                .put("location", "BODY:/id").put("evidence", x.path("response").asText().contains("carol") ? "all rows returned" : "?").put("detail", "id is concatenated into SQL")
                .put("evidence_ref", x.path("ref").asText())));
        tool("set_plan", "{\"steps\":[{\"title\":\"사용자 조회 확인\",\"status\":\"done\"},{\"title\":\"보고\",\"status\":\"done\"}]}");
        finish("요약: SQL 인젝션 1건 확인 · program=" + opt(a, "--cyber-access-program") + " · ko=" + prompt.contains("reads in Korean"), null);
    }
}
