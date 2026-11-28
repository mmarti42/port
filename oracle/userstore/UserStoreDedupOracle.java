package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.apache.ranger.admin.client.EmbeddedResourcePolicySource;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.junit.Test;

import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

public class UserStoreDedupOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SERVICE = "gpdb_dev";

    // With the service still present, an unavailable user store makes the
    // real RangerUserStoreRefresher read its last on-disk snapshot.
    public static class CachedSource extends EmbeddedResourcePolicySource {
        @Override public RangerUserStore getUserStoreIfUpdated(long version, long lastActivation) {
            return null;
        }
    }

    @Test public void initialUserStoreDocuments() throws Exception {
        Path fixtures = Path.of("/fixtures/userstore");
        JsonNode suite = JSON.readTree(fixtures.resolve("dedup.json").toFile());
        for (var row : suite.get("bootstrap")) {
            String name = row.path("name").asText();
            Path resources = Files.createTempDirectory(Path.of("/oracle/resources"), "user-bootstrap-");
            Files.copy(fixtures.resolve("dedup-policies.json"), resources.resolve(SERVICE + ".json"));
            for (String suffix : List.of("_roles", "_tag"))
                Files.writeString(resources.resolve(SERVICE + suffix + ".json"), "{}");
            Path userFile = resources.resolve(SERVICE + "_userstore.json");
            JsonNode packet = name.equals("assigned") ? suite.get("store") : row.get("document");
            var config = new Properties();
            config.setProperty("ranger.authz.init.services", SERVICE);
            config.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
            config.setProperty("ranger.authz.default.policy.cache.dir", Files.createTempDirectory("user-cache-").toString());
            config.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/" + resources.getFileName());
            config.setProperty("ranger.authz.default.policy.source.impl", EmbeddedResourcePolicySource.class.getName());
            config.setProperty("ranger.authz.audit.is.enabled", "false");
            if (row.path("seedAssigned").asBoolean()) {
                JSON.writeValue(userFile.toFile(), suite.get("store"));
                check(config, true, row.get("restoredAllow"), name + " seeded cache");
            }
            if (packet != null) JSON.writeValue(userFile.toFile(), packet);
            check(config, true, row.get("allow"), name, row.path("attributeError").asBoolean());
            Files.writeString(userFile, "null");
            check(config, true, row.has("restoredAllow") ? row.get("restoredAllow") : row.get("allow"),
                    name + " after restart with null", row.path("restoredAttributeError").asBoolean());
        }
    }

    @Test public void publicDecisionsAcrossReadersAndCache() throws Exception {
        Path fixtures = Path.of("/fixtures/userstore");
        JsonNode suite = JSON.readTree(fixtures.resolve("dedup.json").toFile());
        byte[] policies = Files.readAllBytes(fixtures.resolve("dedup-policies.json"));
        byte[] users = JSON.writeValueAsBytes(suite.get("store"));
        Path embedded = Files.createTempDirectory(Path.of("/oracle/resources"), "dedup-");
        Files.write(embedded.resolve(SERVICE + ".json"), policies);
        Files.write(embedded.resolve(SERVICE + "_userstore.json"), users);
        Files.writeString(embedded.resolve(SERVICE + "_roles.json"), "{}");
        Files.writeString(embedded.resolve(SERVICE + "_tag.json"), "{}");
        var downloads = new AtomicInteger();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                String path = exchange.getRequestURI().getPath();
                byte[] body;
                if (path.contains("/policies/download/")) body = policies;
                else if (path.contains("/xusers/")) { downloads.incrementAndGet(); body = users; }
                else { exchange.sendResponseHeaders(304, -1); return; }
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            for (JsonNode row : suite.get("cases")) {
                String source = row.get("source").asText();
                var cache = Files.createTempDirectory("dedup-cache-");
                Properties props = new Properties();
                props.setProperty("ranger.authz.init.services", SERVICE);
                props.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
                props.setProperty("ranger.authz.default.policy.cache.dir", cache.toString());
                props.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/" + embedded.getFileName());
                props.setProperty("ranger.authz.audit.is.enabled", "false");
                if (source.equals("embedded")) {
                    props.setProperty("ranger.authz.default.policy.source.impl", EmbeddedResourcePolicySource.class.getName());
                } else {
                    props.setProperty("ranger.authz.default.policy.rest.url", "http://127.0.0.1:" + server.getAddress().getPort());
                }
                int before = downloads.get();
                check(props, row.get("dedup").asBoolean(), row.get("allow"), source);
                if (source.equals("admin")) assertTrue("Admin's user-store endpoint was read", downloads.get() > before);
                try (var files = Files.list(cache)) {
                    assertTrue("the real refresher wrote its cache", files.anyMatch(p -> p.getFileName().toString().endsWith("_userstore.json")));
                }
                props.setProperty("ranger.authz.default.policy.source.impl", CachedSource.class.getName());
                for (boolean restored : List.of(true, false)) {
                    Path copy = Files.createTempDirectory("dedup-restart-");
                    try (var files = Files.list(cache)) {
                        for (Path path : files.toList()) Files.copy(path, copy.resolve(path.getFileName()));
                    }
                    props.setProperty("ranger.authz.default.policy.cache.dir", copy.toString());
                    check(props, restored, row.get(restored ? "restoreTrue" : "restoreFalse"), source + " cache");
                    if (restored) check(props, false, row.get("restoreTrue"), source + " cache after a dedup restart");
                }
            }
        } finally {
            server.stop(0);
        }
    }

    private static void check(Properties props, boolean dedup, JsonNode allow, String source) throws Exception {
        check(props, dedup, allow, source, false);
    }

    private static void check(Properties props, boolean dedup, JsonNode allow, String source, boolean attributeError) throws Exception {
        props.setProperty("ranger.authz.service." + SERVICE + ".dedup.strings", Boolean.toString(dedup));
        var authz = new RangerEmbeddedAuthorizer(props);
        try {
            authz.init();
            long id = 851;
            for (String resource : List.of("names", "membership", "attribute")) {
                var request = JSON.createObjectNode();
                request.putObject("user").put("name", "z");
                var access = request.putObject("access");
                access.putObject("resource").put("name", "database:" + resource);
                access.putArray("permissions").add("select");
                request.putObject("context").put("serviceName", SERVICE);
                var typedRequest = JSON.treeToValue(request, RangerAuthzRequest.class);
                if (attributeError && resource.equals("attribute")) {
                    var error = assertThrows(source, NullPointerException.class, () -> authz.authorize(typedRequest));
                    assertTrue(source + ": " + error, error.getMessage().contains("userAttrMapping"));
                    id++;
                    continue;
                }
                JsonNode result = JSON.valueToTree(authz.authorize(typedRequest));
                boolean allowed = JSON.convertValue(allow, List.class).contains(resource);
                String expected = allowed ? "ALLOW" : "DENY";
                String label = source + " dedup=" + dedup + " " + resource + " " + result;
                assertEquals(label, expected, result.path("decision").asText());
                var perm = result.at("/permissions/select/access");
                assertEquals(label, expected, perm.path("decision").asText());
                assertEquals(label, allowed ? id : -1, perm.at("/policy/id").asLong());
                assertEquals(label, allowed ? "2" : "", perm.at("/policy/version").asText());
                id++;
            }
        } finally {
            authz.close();
        }
    }
}
