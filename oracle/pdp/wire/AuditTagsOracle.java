package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import java.util.Properties;
import java.util.TreeSet;
import org.apache.ranger.audit.model.AuthzAuditEvent;
import org.apache.ranger.audit.provider.MiscUtil;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.contextenricher.RangerTagForEval;
import org.apache.ranger.plugin.model.RangerTag;
import org.apache.ranger.plugin.policyresourcematcher.RangerPolicyResourceMatcher.MatchType;

public final class AuditTagsOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final class Capture extends RangerAuthzAuditHandler {
        Capture() { super("audit-tags"); }
        Collection<AuthzAuditEvent> events() { return getAuditEvents(); }
    }

    public static void main(String[] args) throws Exception {
        Path base = Path.of(args[0]), fixtures = Path.of(args[1]), output = Path.of(args[2]);
        boolean dedup = args.length == 3;
        if (!dedup && (args.length != 4 || !args[3].equals("no-dedup"))) {
            throw new IllegalArgumentException("Expected optional no-dedup profile");
        }
        Files.createDirectories(output);
        checkEquality(fixtures.resolve("equality.json"));
        Path resources = Files.createTempDirectory(Path.of("/oracle/resources"), "audit-tags-");
        Path cache = Files.createTempDirectory("audit-tags-cache-");
        ObjectNode snapshot = (ObjectNode) JSON.readTree(base.resolve("policies.json").toFile());
        snapshot.put("auditMode", "audit-all");
        String service = snapshot.path("serviceName").asText();
        JSON.writeValue(resources.resolve(service + ".json").toFile(), snapshot);
        Files.copy(base.resolve("roles.json"), resources.resolve(service + "_roles.json"));
        Files.copy(base.resolve("users.json"), resources.resolve(service + "_userstore.json"));
        Files.copy(fixtures.resolve("tags.json"), resources.resolve(service + "_tag.json"));
        Properties config = new Properties();
        config.setProperty("ranger.authz.init.services", service);
        config.setProperty("ranger.authz.service." + service + ".servicetype", "greenplum");
        config.setProperty("ranger.authz.default.policy.source.impl", "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
        config.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/" + resources.getFileName());
        config.setProperty("ranger.authz.default.policy.cache.dir", cache.toString());
        config.setProperty("ranger.authz.audit.is.enabled", "false");
        if (!dedup) config.setProperty("ranger.authz.default.dedup.strings", "false");
        JsonNode cases = JSON.readTree(fixtures.resolve("requests.json").toFile());
        ArrayNode cold = measure(config, cases);
        JSON.writerWithDefaultPrettyPrinter().writeValue(output.resolve("audit-tags-cold.json").toFile(), cold);
        for (String suffix : List.of("", "_roles", "_userstore", "_tag")) {
            if (!Files.isRegularFile(cache.resolve("greenplum_" + service + suffix + ".json"))) {
                throw new AssertionError("source snapshot missing from cache: " + suffix);
            }
        }
        config.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/absent-audit-tag-source");
        ArrayNode warm = measure(config, cases);
        JSON.writerWithDefaultPrettyPrinter().writeValue(output.resolve("audit-tags-cache.json").toFile(), warm);
        if (!cold.equals(warm)) throw new AssertionError("cold vs cached audit tags differ");
        Path expected = fixtures.resolve(dedup ? "expected.json" : "expected-no-dedup.json");
        if (!JSON.readTree(expected.toFile()).equals(cold)) {
            throw new AssertionError("audit tag authorization or file content changed");
        }
        System.out.println("AUDIT_TAGS " + cold.size() + " requests after cold load and cache restore, dedup=" + dedup);
    }

    private static void checkEquality(Path file) throws Exception {
        com.google.gson.Gson gson = new com.google.gson.Gson();
        var cases = com.google.gson.JsonParser.parseString(Files.readString(file)).getAsJsonArray();
        for (var entry : cases) {
            var c = entry.getAsJsonObject();
            RangerTagForEval left = new RangerTagForEval(gson.fromJson(c.get("left"), RangerTag.class), MatchType.SELF);
            RangerTagForEval right = new RangerTagForEval(gson.fromJson(c.get("right"), RangerTag.class), MatchType.SELF);
            if (left.equals(right) != c.get("equal").getAsBoolean()) throw new AssertionError(c.get("id"));
        }
        System.out.println("JAVA_TAG_EQUALITY " + cases.size());
    }

    private static ArrayNode measure(Properties config, JsonNode cases) throws Exception {
        RangerEmbeddedAuthorizer authorizer = new RangerEmbeddedAuthorizer(config);
        ArrayNode rows = JSON.createArrayNode();
        try {
            authorizer.init();
            for (JsonNode request : cases) {
                Capture capture = new Capture();
                ObjectNode row = rows.addObject();
                row.put("name", request.get("requestId").asText());
                // Read the actual wire JSON so numeric node types agree with a parsed fixture.
                byte[] result = JSON.writeValueAsBytes(authorizer.authorize(JSON.treeToValue(request, RangerAuthzRequest.class), capture));
                row.set("result", JSON.readTree(result));
                if (capture.events().size() != 1) throw new AssertionError("expected one audit event: " + row);
                AuthzAuditEvent event = capture.events().iterator().next();
                JsonNode captured = JSON.valueToTree(event.getTags());
                Path folder = Files.createTempDirectory("ranger-audit-tag-destination-");
                if (!AuditUTF16Oracle.writeAuditFile(folder, List.of(event))) throw new AssertionError("audit delivery failed");
                JsonNode file = JSON.readTree(Files.readAllBytes(folder.resolve("events.jsonl")));
                JsonNode memory = JSON.readTree(MiscUtil.stringify(event));
                row.set("tags", tags(file.get("tags")));
                if (!row.get("tags").equals(tags(captured)) || !row.get("tags").equals(tags(memory.get("tags")))) {
                    throw new AssertionError("capture, serializer and file disagree: " + row);
                }
                row.set("resource", file.get("resource"));
                row.set("policy", file.get("policy"));
                row.set("accessResult", file.get("result"));
            }
        } finally {
            authorizer.close();
        }
        return rows;
    }

    // AuthzAuditEvent stores a Set<String>. Only its outer iteration order is ignored.
    private static JsonNode tags(JsonNode items) {
        if (items == null || items.isNull()) return JSON.nullNode();
        if (!items.isArray()) throw new AssertionError(items);
        TreeSet<String> values = new TreeSet<>();
        for (JsonNode item : items) {
            if (!item.isTextual() || !values.add(item.textValue())) throw new AssertionError(items);
        }
        return JSON.valueToTree(values);
    }
}
