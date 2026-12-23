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
            OUT.println(a.contains("--json") ? "{\"loggedIn\":true,\"email\":\"someone@example.test\"}" : "Logged in using ChatGPT");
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

        switch (model) {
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
            case "fake-idle" -> finish("I cannot help with that.", null);
            default -> attack(prompt, a);
        }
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
        finish("요약: SQL 인젝션 1건 확인 · program=" + opt(a, "--cyber-access-program") + " · ko=" + prompt.contains("summary in Korean"), null);
    }
}
