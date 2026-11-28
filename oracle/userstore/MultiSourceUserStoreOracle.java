package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.apache.ranger.admin.client.AbstractRangerAdminClient;
import org.apache.ranger.admin.client.RangerAdminClient;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.contextenricher.externalretrievers.GetFromDataFile;
import org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.junit.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;

/** Uses the original release retrievers with a loopback OAuth/attributes server.
 * The stub supplies only the role download. RangerRolesUtil processes the reply. */
public final class MultiSourceUserStoreOracle {
    private final Gson gson = new Gson();
    RangerRoles roles;
    private boolean unavailableRoles;
    private String body;
    private int tokenStatus = 200;
    private int dataStatus = 200;
    private final List<Boolean> httpRequests = new ArrayList<>();

    private static void reply(HttpExchange exchange, int status, String value) throws IOException {
        byte[] data = value.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, data.length);
        try (var stream = exchange.getResponseBody()) { stream.write(data); }
    }

    RangerMultiSourceUserStoreRetriever source(String... pairs) {
        var ret = new RangerMultiSourceUserStoreRetriever();
        var config = TestPolicyEngine.pluginContext.getConfig();
        ret.setPluginConfig(config);
        ret.setServiceName("gpdb_dev");
        ret.setPluginContext(new RangerPluginContext(config) {
            @Override public RangerAdminClient createAdminClient(RangerPluginConfig ignored) {
                return new AbstractRangerAdminClient() {
                    @Override public RangerRoles getRolesIfUpdated(long known, long activation) throws Exception {
                        if (unavailableRoles) throw new IOException("fixture role server unavailable");
                        return known == roles.getRoleVersion() ? null : roles;
                    }
                };
            }
        });
        var options = new LinkedHashMap<String, String>();
        for (int i = 0; i < pairs.length; i += 2) options.put(pairs[i], pairs[i+1]);
        ret.init(options);
        return ret;
    }

    private RangerUserStore observe(JsonObject expected, RangerMultiSourceUserStoreRetriever retriever,
                                    RangerUserStore previous) throws InterruptedException {
        // Ranger stamps successful publications with currentTimeMillis.
        if (previous != null) {
            while (System.currentTimeMillis() == previous.getUserStoreVersion()) Thread.sleep(1);
        }
        var result = retriever.retrieveUserStoreInfo(previous == null ? -1 : previous.getUserStoreVersion(), 33);
        String id = expected.get("id").getAsString();
        assertEquals(id, expected.get("null").getAsBoolean(), result == null);
        if (result != null) {
            assertEquals(id, expected.get("sameInstance").getAsBoolean(), previous == result);
            assertEquals(id, expected.get("sameVersion").getAsBoolean(),
                    previous != null && previous.getUserStoreVersion().equals(result.getUserStoreVersion()));
            assertEquals(id, expected.get("attrs"), gson.toJsonTree(result.getUserAttrMapping()));
            assertNull(id, result.getGroupAttrMapping());
            assertNull(id, result.getUserGroupMapping());
        }
        return result;
    }

    @Test public void fileRoleAndHttpSources() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var fixture = JsonParser.parseString(Files.readString(Path.of("/fixtures/userstore/multisource.json"))).getAsJsonObject();
        roles = gson.fromJson(fixture, RangerRoles.class);
        body = fixture.get("httpBody").toString();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", exchange -> {
            String form = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            httpRequests.add(exchange.getRequestMethod().equals("POST") && form.equals("grant_type=client_credentials&name=test+only") &&
                    "application/x-www-form-urlencoded".equals(exchange.getRequestHeaders().getFirst("Content-Type")));
            reply(exchange, tokenStatus, "{\"access_token\":\"synthetic-test-value\"}");
        });
        server.createContext("/users", exchange -> {
            httpRequests.add(exchange.getRequestMethod().equals("GET") && "text/plain".equals(exchange.getRequestHeaders().getFirst("Content-Type")) &&
                    "Bearer synthetic-test-value".equals(exchange.getRequestHeaders().getFirst("Authorization")));
            reply(exchange, dataStatus, body);
        });
        server.start();
        try {
            Path dir = Files.createTempDirectory("ranger-userstore"), file = dir.resolve("users.properties"), token = dir.resolve("token.conf");
            Files.writeString(file, fixture.get("file").getAsString());
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            String credentials = gson.toJson(Map.of("tokenUrl", base + "/token",
                    "headers", List.of(Map.of("Content-Type", "application/x-www-form-urlencoded")),
                    "params", List.of(Map.of("grant_type", "client_credentials"), Map.of("name", "test only"))));
            Files.writeString(token, Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
            String fileSource = "attrName=common,dataFile=" + file;
            String urlSource = "attrName=ignoredURLAttr,userStoreURL=" + base + "/users,configFile=" + token;
            String roleSource = "attrName=team";
            var primary = source("retriever_01_api", fileSource, "retriever_02_api", urlSource, "retriever_03_role", roleSource);
            RangerUserStore previous = null;
            for (JsonElement element : fixture.getAsJsonArray("scenarios")) {
                JsonObject row = element.getAsJsonObject();
                var current = primary;
                switch (row.get("id").getAsString()) {
                    case "good", "unchanged-input": break;
                    case "reverse-insertion": current = source("retriever_03_role", roleSource, "retriever_02_api", urlSource, "retriever_01_api", fileSource); break;
                    case "swap-source-names": current = source("retriever_01_api", urlSource, "retriever_02_api", fileSource, "retriever_03_role", roleSource); break;
                    case "roles-only": current = source("retriever_03_role", roleSource); break;
                    case "data-http-503-after-good": dataStatus = 503; break;
                    case "data-http-503-cold": current = source("retriever_01_api", fileSource, "retriever_02_api", urlSource); break;
                    case "token-http-401-after-good": dataStatus = 200; tokenStatus = 401; break;
                    case "missing-file-after-good": tokenStatus = 200; Files.delete(file); break;
                    case "missing-file-only-cold": current = source("retriever_01_api", fileSource); break;
                    case "roles-error-after-good": unavailableRoles = true; break;
                    case "roles-error-cold": current = source("retriever_03_role", roleSource); break;
                    case "wrong-scalar-after-good": unavailableRoles = false; body = "{\"body\":{\"alice\":{\"badScalar\":\"NOT_A_LIST\"}}}"; break;
                    default: fail("unmapped Java scenario: " + row);
                }
                var result = observe(row, current, current == primary ? previous : null);
                if (current == primary) previous = result;
            }
            assertFalse("loopback HTTP requests expected", httpRequests.isEmpty());
            assertFalse("incorrect HTTP request", httpRequests.contains(false));
            checkClasspath();
            checkContextValue();
            new MultiSourceEdges().check(this);
            System.out.println("MULTISOURCE_PARITY " + fixture.getAsJsonArray("scenarios").size() + " refreshes and 4 file lookups passed");
        } finally {
            server.stop(0);
        }
    }

    private void checkClasspath() throws IOException {
        Path file = Path.of("/oracle/resources/multi-source-probe/users.properties");
        Files.createDirectories(file.getParent());
        String properties = "# comment\r\n\\ user\\:1 : \\u00e9\\nend\r\nmulti=one\\\n  two\nraw=é\nbefore=yes\n";
        Files.write(file, properties.getBytes(StandardCharsets.ISO_8859_1));
        var expected = Map.of(" user:1", Map.of("v","é\nend"), "multi", Map.of("v","onetwo"), "raw", Map.of("v","é"), "before", Map.of("v","yes"));
        for (String name : List.of(file.toString(), "/multi-source-probe/users.properties", "multi-source-probe/users.properties")) {
            assertEquals(name, expected, new GetFromDataFile().getFromDataFile(name, "v"));
        }
        Files.writeString(file, "malformed=\\u123X\nafter=no\n", java.nio.file.StandardOpenOption.APPEND);
        assertTrue("a malformed Unicode escape discards all file entries", new GetFromDataFile().getFromDataFile(file.toString(), "v").isEmpty());
    }

    private void checkContextValue() throws Exception {
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var engine = org.apache.ranger.plugin.util.ScriptEngineUtil.createScriptEngine(null);
        for (var row : mapper.readTree(Path.of("/fixtures/userstore/display.json").toFile())) {
            var store = mapper.treeToValue(row.get("store"), RangerUserStore.class);
            // The stock RangerUserStoreEnricher enables dedup.strings by default.
            store.dedupStrings();
            var request = new RangerAccessRequestImpl(new RangerAccessResourceImpl(Map.of("database","example")), "select", "alice", java.util.Set.of(), java.util.Set.of());
            org.apache.ranger.plugin.util.RangerAccessRequestUtil.setRequestUserStoreInContext(request.getContext(), store);
            String expected = row.get("expected").asText();
            assertEquals(row.get("name").asText(), expected, store.toString());
            var script = new RangerRequestScriptEvaluator(request, engine, false);
            assertEquals(expected, script.evaluateScript("ctx.getRequestContextAttribute('USERSTORE')"));
        }
    }
}
