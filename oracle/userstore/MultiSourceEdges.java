package org.apache.ranger.plugin.policyengine;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import org.apache.ranger.plugin.contextenricher.externalretrievers.GetFromURL;
import org.apache.ranger.plugin.util.RangerRoles;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import static org.junit.Assert.assertEquals;

final class MultiSourceEdges {
    private final Gson gson = new Gson();
    private JsonObject request, observed;
    private Path config;
    private String base;

    void check(MultiSourceUserStoreOracle oracle) throws Exception {
        var file = Path.of("/fixtures/userstore/transport.json");
        JsonObject suite = JsonParser.parseString(Files.readString(file)).getAsJsonObject();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", x -> handle(x, true));
        server.createContext("/data", x -> handle(x, false));
        for (String name : List.of("one", "two")) {
            server.createContext("/" + name, x -> {
                var attrs = Map.of("shared", Map.of("collision", List.of(name), name, List.of(name)), name, Map.of("only", List.of(name)));
                reply(x, 200, gson.toJson(Map.of("body", attrs)));
            });
        }
        server.start();
        try {
            config = Files.createTempFile("multisource-token", ".conf");
            base = "http://127.0.0.1:" + server.getAddress().getPort();
            JsonObject defaults = suite.getAsJsonObject("defaults");
            int count = 0;
            for (var item : suite.getAsJsonArray("transport")) {
                request = defaults.deepCopy();
                for (var kv : item.getAsJsonObject().entrySet()) request.add(kv.getKey(), kv.getValue());
                observed = new JsonObject();
                writeConfig(request.getAsJsonObject("config"));
                try {
                    var data = new GetFromURL().getFromURL(base + "/data", config.toString());
                    observed.add("attrs", gson.toJsonTree(data));
                    observed.addProperty("valid", true);
                } catch (Exception ex) {
                    observed.addProperty("valid", false);
                }
                assertEquals(request.get("id").getAsString(), request.get("expected"), observed);
                count++;
            }
            request = defaults;
            writeConfig(defaults.getAsJsonObject("config"));
            for (var item : suite.getAsJsonArray("sourceOrders")) {
                JsonObject test = item.getAsJsonObject();
                var args = new ArrayList<String>();
                for (var key : test.getAsJsonArray("keys")) {
                    String name = key.getAsString();
                    String endpoint = name.contains("Aa") || name.contains("10") ? "one" : "two";
                    args.add(name);
                    args.add("attrName=unused,userStoreURL=" + base + "/" + endpoint + ",configFile=" + config);
                }
                var source = oracle.source(args.toArray(String[]::new));
                assertEquals(test.toString(), test.get("attrs"), gson.toJsonTree(source.retrieveUserStoreInfo(-1, 0).getUserAttrMapping()));
                count++;
            }
            for (var item : suite.getAsJsonArray("roleOrders")) {
                JsonObject test = item.getAsJsonObject(), roles = new JsonObject();
                roles.addProperty("roleVersion", 4);
                var rs = new JsonArray();
                for (var n : test.getAsJsonArray("names")) {
                    rs.add(gson.toJsonTree(Map.of("name", n.getAsString(), "users", List.of(Map.of("name", "member")))));
                }
                roles.add("rangerRoles", rs);
                oracle.roles = gson.fromJson(roles, RangerRoles.class);
                var source = oracle.source("retriever_1_role", "attrName=scope");
                assertEquals(test.toString(), test.get("attrs"), gson.toJsonTree(source.retrieveUserStoreInfo(-1, 0).getUserAttrMapping()));
                count++;
            }
            System.out.println("MULTISOURCE_HTTP_PARITY " + count + " transport and collision observations passed");
        } finally {
            server.stop(0);
        }
    }

    private void writeConfig(JsonObject settings) throws IOException {
        var conf = settings.deepCopy();
        conf.addProperty("tokenUrl", base + "/token");
        Files.writeString(config, Base64.getEncoder().encodeToString(conf.toString().getBytes(StandardCharsets.UTF_8)));
    }

    private void handle(HttpExchange x, boolean token) throws IOException {
        if (token) {
            observed.addProperty("form", new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            observed.addProperty("content", x.getRequestHeaders().getFirst("Content-Type"));
        } else {
            observed.addProperty("auth", x.getRequestHeaders().getFirst("Authorization"));
        }
        reply(x, request.get(token ? "tokenStatus" : "status").getAsInt(), request.get(token ? "token" : "response").getAsString());
    }

    private void reply(HttpExchange x, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        boolean noContent = status == 204 || status == 304;
        x.sendResponseHeaders(status, noContent ? -1 : bytes.length);
        if (!noContent) x.getResponseBody().write(bytes);
        x.close();
    }
}
