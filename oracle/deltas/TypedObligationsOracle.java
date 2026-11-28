package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResult;
import org.apache.ranger.plugin.policyengine.RangerPolicyEngineImpl;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.PolicyRefresher;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

import static org.apache.ranger.authz.embedded.PermissionsOracle.*;
import static org.junit.Assert.assertNotNull;

/** The actual plugin computes the public response and each underlying obligation. */
public final class TypedObligationsOracle {
    private static final String SERVICE = "gp_typed_results";
    private static final long ACCESS_TIME = 1738368000000L;

    private static final class Validator extends RangerEmbeddedAuthorizer {
        Validator(Properties properties) { super(properties); }
        void prepare(RangerAuthzRequest request) throws Exception { validateRequest(request); }
    }

    private static ObjectNode obligation(RangerAccessResult result) {
        ObjectNode out = mapper.createObjectNode();
        out.put("isAllowed", result.getIsAllowed()).put("isAccessDetermined", result.getIsAccessDetermined());
        out.put("isAudited", result.getIsAudited()).put("policyId", result.getPolicyId());
        out.put("policyVersion", result.getPolicyVersion());
        out.put("maskType", result.getMaskType()).put("maskCondition", result.getMaskCondition());
        out.put("maskedValue", result.getMaskedValue()).put("filterExpr", result.getFilterExpr());
        return out;
    }

    private static ObjectNode observe(RangerAuthzPlugin embedded, Validator validator, JsonNode suite) throws Exception {
        ObjectNode rows = mapper.createObjectNode();
        var elements = mapper.convertValue(suite.get("resource"), new TypeReference<Map<String,Object>>() {});
        for (JsonNode name : suite.get("users")) {
            String user = name.asText();
            ObjectNode request = mapper.createObjectNode().put("requestId", user);
            request.putObject("context").put("serviceName", SERVICE).put("accessTime", ACCESS_TIME);
            request.putObject("user").put("name", user);
            var access = request.putObject("access");
            access.putObject("resource").put("name", suite.get("rrn").asText());
            access.putArray("permissions").add("select");
            var wire = mapper.treeToValue(request, RangerAuthzRequest.class);
            validator.prepare(wire);
            var row = rows.putObject(user);
            row.set("wire", mapper.valueToTree(embedded.authorize(wire, null)));
            var raw = new RangerAccessRequestImpl(new RangerAccessResourceImpl(elements), "select", user, Set.of(), Set.of());
            raw.setAccessTime(new Date(ACCESS_TIME));
            row.set("mask", obligation(embedded.getPlugin().evalDataMaskPolicies(raw, null)));
            row.set("filter", obligation(embedded.getPlugin().evalRowFilterPolicies(raw, null)));
        }
        return rows;
    }

    static ServicePolicies reloadPolicyCache(PolicyRefresher cache, ServicePolicies doc) throws Exception {
        cache.saveToCache(doc);
        var read = PolicyRefresher.class.getDeclaredMethod("loadFromCache");
        read.setAccessible(true);
        var restored = (ServicePolicies) read.invoke(cache);
        assertNotNull("PolicyRefresher.loadFromCache", restored);
        return restored;
    }

    private static ObjectNode fromCache(PolicyRefresher cache, ServicePolicies doc, Properties config,
                                        Validator validator, JsonNode suite) throws Exception {
        var restored = reloadPolicyCache(cache, doc);
        var fresh = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", config);
        try {
            fresh.getPlugin().setPolicies(restored);
            return observe(fresh, validator, suite);
        } finally {
            fresh.cleanup();
        }
    }

    @Test
    public void publicResultsAcrossRefreshAndRestore() throws Exception {
        var base = fixtures.resolve("embedded");
        var suite = mapper.readTree(base.resolve("typed-lifecycle.json").toFile());
        var cacheDir = Files.createTempDirectory("ranger-typed-obligations-");
        Properties config = new Properties();
        config.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
        config.setProperty("ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
        config.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tag.retriever", "true");
        config.setProperty("ranger.plugin.greenplum.policy.cache.dir", cacheDir.toString());
        // Creating a PolicyRefresher requires a client URL even for disk operations.
        config.setProperty("ranger.plugin.greenplum.policy.rest.url", "http://127.0.0.1:1");
        var embedded = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", config);
        try {
            var full = gson.fromJson(Files.readString(base.resolve(suite.get("policies").asText())), ServicePolicies.class);
            var delta = gson.fromJson(Files.readString(base.resolve(suite.get("delta").asText())), ServicePolicies.class);
            delta.setPolicies(null);
            var plugin = embedded.getPlugin();
            var validator = new Validator(config);
            var cache = new PolicyRefresher(plugin);
            plugin.setPolicies(full);
            var stages = mapper.createObjectNode();
            stages.set("initial", observe(embedded, validator, suite));
            stages.set("fullCache", fromCache(cache, full, config, validator, suite));
            var getter = RangerBasePlugin.class.getDeclaredMethod("getPolicyEngine");
            getter.setAccessible(true);
            var saved = ServicePolicies.applyDelta(delta, (RangerPolicyEngineImpl) getter.invoke(plugin));
            plugin.setPolicies(delta);
            stages.set("delta", observe(embedded, validator, suite));
            stages.set("deltaCache", fromCache(cache, saved, config, validator, suite));
            mapper.writerWithDefaultPrettyPrinter().writeValue(Path.of("/results/java-typed-obligations.json").toFile(), stages);
        } finally {
            embedded.cleanup();
            try (var files = Files.list(cacheDir)) {
                for (var file : files.toList()) Files.delete(file);
            }
            Files.delete(cacheDir);
        }
    }
}
