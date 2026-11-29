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
import org.apache.ranger.audit.model.AuthzAuditEvent;
import org.apache.ranger.audit.provider.MiscUtil;
import org.apache.ranger.authz.model.RangerAuthzRequest;

public final class AuditModeOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final class Capture extends RangerAuthzAuditHandler {
        Capture() { super("audit-modes"); }
        Collection<AuthzAuditEvent> events() { return getAuditEvents(); }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[1]);
        JsonNode inputs = JSON.readTree(dir.resolve("inputs.json").toFile());
        ObjectNode results = JSON.createObjectNode();
        var profiles = inputs.get("profiles").fields();
        while (profiles.hasNext()) {
            var profile = profiles.next();
            ObjectNode snapshot = inputs.get("snapshot").deepCopy();
            snapshot.setAll((ObjectNode) profile.getValue());
            String service = snapshot.get("serviceName").asText();
            Path source = Files.createTempDirectory(Path.of("/oracle/resources"), "audit-modes-");
            Path cache = Files.createTempDirectory("audit-modes-cache-");
            JSON.writeValue(source.resolve(service + ".json").toFile(), snapshot);
            Properties config = new Properties();
            config.setProperty("ranger.authz.init.services", service);
            config.setProperty("ranger.authz.service." + service + ".servicetype", "greenplum");
            config.setProperty("ranger.authz.default.policy.source.impl", "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
            String sourcePath = "ranger.authz.default.policy.source.embedded_resource.path";
            config.setProperty(sourcePath, "/" + source.getFileName());
            config.setProperty("ranger.authz.default.policy.cache.dir", cache.toString());
            config.setProperty("ranger.authz.audit.is.enabled", "false");
            JsonNode loaded = measure(config, inputs.get("requests"));
            if (!Files.isRegularFile(cache.resolve("greenplum_" + service + ".json"))) throw new AssertionError("policy cache missing");
            config.setProperty(sourcePath, "/absent-audit-modes-source");
            JsonNode restored = measure(config, inputs.get("requests"));
            if (!loaded.equals(restored)) throw new AssertionError("cache changed results: " + profile.getKey());
            results.set(profile.getKey(), loaded);
        }
        Path expected = dir.resolve("expected.json");
        if (args[0].equals("record")) {
            // One profile per line keeps the fixture readable in diffs.
            var lines = new java.util.ArrayList<String>();
            results.fields().forEachRemaining(entry -> lines.add("  " + JSON.getNodeFactory().textNode(entry.getKey()) + ":" + entry.getValue()));
            Files.writeString(expected, "{\n" + String.join(",\n", lines) + "\n}\n");
        } else if (!args[0].equals("verify") || !results.equals(JSON.readTree(expected.toFile()))) {
            throw new AssertionError("embedded audit mode results differ");
        }
        System.out.println("AUDIT_MODES " + results.size() + " profiles x " + inputs.get("requests").size() + " requests x 2 phases");
    }

    private static ObjectNode measure(Properties config, JsonNode requests) throws Exception {
        ObjectNode rows = JSON.createObjectNode();
        RangerEmbeddedAuthorizer pdp = new RangerEmbeddedAuthorizer(config);
        try {
            pdp.init();
            for (JsonNode request : requests) {
                Capture capture = new Capture();
                ObjectNode row = rows.putObject(request.get("requestId").asText());
                var decision = pdp.authorize(JSON.treeToValue(request, RangerAuthzRequest.class), capture);
                row.set("response", JSON.readTree(JSON.writeValueAsBytes(decision)));
                ArrayNode events = row.putArray("events");
                for (AuthzAuditEvent event : capture.events()) {
                    JsonNode wire = JSON.readTree(MiscUtil.stringify(event));
                    ObjectNode selected = events.addObject();
                    for (String key : List.of("reqUser", "resource", "action", "result", "policy", "policy_version")) {
                        selected.set(key, wire.get(key));
                    }
                }
            }
        } finally {
            pdp.close();
        }
        return rows;
    }
}
