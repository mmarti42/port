package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.authz.api.RangerAuthzException;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.authz.model.RangerResourcePermissionsRequest;
import org.apache.ranger.plugin.util.PolicyRefresher;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

import java.nio.file.Files;
import java.util.Properties;

import static org.apache.ranger.authz.embedded.PermissionsOracle.*;
import static org.junit.Assert.assertEquals;

public final class ValidTypedTreeOracle {
    private static final String SERVICE = "gp_graph";

    private static final class Validator extends RangerEmbeddedAuthorizer {
        Validator(Properties config) { super(config); }
        void prepare(RangerAuthzRequest r) throws Exception { validateRequest(r); }
        void prepare(RangerResourcePermissionsRequest r) throws Exception { validateRequest(r); }
    }

    private static ObjectNode observe(RangerAuthzPlugin plugin, Validator validator, JsonNode queries)
            throws Exception {
        ObjectNode rows = mapper.createObjectNode();
        for (JsonNode item : queries) {
            var resource = mapper.createObjectNode().put("name", item.get("rrn").asText());
            var ctx = mapper.createObjectNode().put("serviceName", SERVICE).put("accessTime", 1738368000000L);
            var request = mapper.createObjectNode();
            request.set("context", ctx);
            request.putObject("user").put("name", "reader");
            var access = request.putObject("access");
            access.set("resource", resource);
            access.putArray("permissions").add("select");
            var row = rows.putObject(item.get("name").asText());
            try {
                var wire = mapper.treeToValue(request, RangerAuthzRequest.class);
                validator.prepare(wire);
                row.set("authorize", mapper.valueToTree(plugin.authorize(wire, null)));
            } catch (RangerAuthzException ex) {
                row.put("authorizeError", ex.getMessage());
            }
            var aclRequest = mapper.createObjectNode();
            aclRequest.set("resource", resource);
            aclRequest.set("context", ctx);
            try {
                var wire = mapper.treeToValue(aclRequest, RangerResourcePermissionsRequest.class);
                validator.prepare(wire);
                row.set("permissions", mapper.valueToTree(plugin.getResourcePermissions(wire)));
            } catch (RangerAuthzException ex) {
                row.put("permissionsError", ex.getMessage());
            }
        }
        return rows;
    }

    @Test
    public void reloadValidResourceHierarchies() throws Exception {
        var fixture = mapper.readTree(fixtures.resolve("embedded/valid-typed-trees.json").toFile());
        var config = new Properties();
        config.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
        config.setProperty("ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
        config.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tag.retriever", "true");
        var validator = new Validator(config);
        var rows = mapper.createObjectNode();
        var cacheDir = Files.createTempDirectory("ranger-typed-trees-");
        config.setProperty("ranger.plugin.greenplum.policy.cache.dir", cacheDir.toString());
        config.setProperty("ranger.plugin.greenplum.policy.rest.url", "http://127.0.0.1:1");
        var running = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", config);
        try {
            var cache = new PolicyRefresher(running.getPlugin());
            for (var node : fixture.get("versions")) {
                var input = gson.fromJson(node.toString(), ServicePolicies.class);
                running.getPlugin().setPolicies(input);
                rows.set("live" + input.getPolicyVersion(), observe(running, validator, fixture.get("queries")));
                var fresh = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", config);
                try {
                    fresh.getPlugin().setPolicies(TypedObligationsOracle.reloadPolicyCache(cache, input));
                    rows.set("cold" + input.getPolicyVersion(), observe(fresh, validator, fixture.get("queries")));
                } finally {
                    fresh.cleanup();
                }
            }
            var expected = mapper.readTree(fixtures.resolve("embedded/valid-typed-tree-results.json").toFile());
            assertEquals(expected.get("stages").size(), rows.size());
            var stages = expected.get("stages").fields();
            while (stages.hasNext()) {
                var stage = stages.next();
                var entries = stage.getValue().fields();
                assertEquals(stage.getValue().size(), rows.get(stage.getKey()).size());
                while (entries.hasNext()) {
                    var entry = entries.next();
                    assertEquals(stage.getKey() + "/" + entry.getKey(), expected.get("responses").get(entry.getValue().asText()),
                            mapper.readTree(mapper.writeValueAsBytes(rows.get(stage.getKey()).get(entry.getKey()))));
                }
            }
        } finally {
            running.cleanup();
            try (var files = Files.list(cacheDir)) {
                for (var file : files.toList()) Files.delete(file);
            }
            Files.delete(cacheDir);
        }
    }
}
