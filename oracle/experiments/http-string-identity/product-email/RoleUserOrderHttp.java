import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/** Serves the input role snapshot over the Ranger Admin protocol. The production
 * MultiSource retriever populates UserStore and the registered PDP servlet makes each decision.
 */
public final class RoleUserOrderHttp {
    private static final ObjectMapper JSON = new ObjectMapper();

    public static void main(String[] args) throws Exception {
        Path profiles = Path.of(args[0]), fileSuite = Path.of(args[1]), output = Path.of(args[2]);
        JsonNode suite = JSON.readTree(profiles.resolve("profiles.json").toFile());
        ObjectNode policies = (ObjectNode) JSON.readTree(fileSuite.resolve("policies.json").toFile());
        ObjectNode enricher = (ObjectNode) policies.at("/serviceDef/contextEnrichers/0");
        enricher.set("enricherOptions", suite.required("enricherOptions").deepCopy());
        byte[] policyBytes = JSON.writeValueAsBytes(policies);
        ArrayNode cases = (ArrayNode) JSON.readTree(fileSuite.resolve("cases.json").toFile()).required("cases");
        for (JsonNode test : cases) ((ObjectNode) test).putObject("expected");
        ArrayNode observed = JSON.createArrayNode();
        for (JsonNode profile : suite.required("profiles")) {
            for (boolean restore : new boolean[]{false, true}) {
                observed.add(observe(profile, policyBytes, cases, restore));
            }
        }
        if (args.length == 4 && !observed.equals(JSON.readTree(Path.of(args[3]).toFile()))) {
            throw new AssertionError("original role-order HTTP observations changed");
        }
        JSON.writeValue(output.toFile(), observed);
    }

    private static ObjectNode observe(JsonNode profile, byte[] policies, ArrayNode cases, boolean restore)
            throws Exception {
        String name = profile.required("name").asText();
        byte[] roles = JSON.writeValueAsBytes(profile.required("roles"));
        Path work = Files.createTempDirectory("ranger-role-order");
        Path requests = work.resolve("http.json"), policyFile = work.resolve("policies.json");
        Path actual = work.resolve("actual.json");
        Files.write(policyFile, policies);
        // The existing harness flips this flag only after the seeding authorizer has closed.
        EmailSourceProfiles.unavailable = false;
        EmailSourceProfiles.propertiesFile = null;
        AtomicInteger firstRoleDownloads = new AtomicInteger(), restartRoleDownloads = new AtomicInteger();
        HttpServer source = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        source.createContext("/", exchange -> {
            try (exchange) {
                String path = exchange.getRequestURI().getPath();
                byte[] body;
                if (path.endsWith("/roles/download/gpdb_dev")) {
                    body = roles;
                    (EmailSourceProfiles.unavailable ? restartRoleDownloads : firstRoleDownloads).incrementAndGet();
                } else if (path.endsWith("/policies/download/gpdb_dev")) {
                    body = policies;
                } else {
                    exchange.sendResponseHeaders(304, -1);
                    return;
                }
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        source.start();
        try {
            ObjectNode fixture = JSON.createObjectNode()
                    .put("mode", "multi-role").put("convertEmailToUsername", true).put("restoreFromCache", restore);
            fixture.set("cases", cases);
            fixture.putObject("properties")
                    .put("ranger.authz.default.policy.source.impl", "org.apache.ranger.admin.client.RangerAdminRESTClient")
                    .put("ranger.authz.default.policy.rest.url", "http://127.0.0.1:" + source.getAddress().getPort());
            JSON.writeValue(requests.toFile(), fixture);
            EmailSourceHttpOracle.main(new String[]{requests.toString(), policyFile.toString(), actual.toString()});
        } finally {
            source.stop(0);
        }
        if (firstRoleDownloads.get() == 0 || (restore && restartRoleDownloads.get() == 0)) {
            throw new AssertionError(name + ": role downloads during seed/fresh=" + firstRoleDownloads
                    + " and after restart=" + restartRoleDownloads);
        }
        if (restore) {
            try (var files = Files.newDirectoryStream(work, "seeded-*_userstore.json")) {
                var copies = files.iterator();
                if (!copies.hasNext() || !JSON.readTree(copies.next().toFile()).path("userAttrMapping").isObject()
                        || copies.hasNext()) {
                    throw new AssertionError(name + ": missing or invalid UserStore from seeding authorizer");
                }
            }
        }
        ObjectNode result = JSON.createObjectNode().put("name", name).put("restore", restore);
        ArrayNode responses = result.putArray("responses");
        for (JsonNode row : JSON.readTree(actual.toFile())) {
            ObjectNode response = responses.addObject();
            for (String key : List.of("name", "status", "contentType", "json")) {
                response.set(key, row.required(key));
            }
        }
        System.out.println("ROLE_ORDER_HTTP " + name + " restore=" + restore + " roleDownloads="
                + firstRoleDownloads + "/" + restartRoleDownloads + " responses=" + responses.size());
        return result;
    }
}
