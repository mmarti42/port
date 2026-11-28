package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.authz.model.RangerResourcePermissionsRequest;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerPolicyEngineImpl;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;
import static org.apache.ranger.authz.embedded.PermissionsOracle.*;
import static org.junit.Assert.*;

/** Compares live and cached policy generations through the released embedded authorizer. */
public class TypedDefinitionOracle {
    private static final String SERVICE = "gpdb_dev";
    private static final long ACCESS_TIME = 1738368000000L;

    private static ObjectNode read(String file) throws Exception {
        return (ObjectNode) mapper.readTree(fixtures.resolve("evaluator-state/" + file).toFile());
    }

    private static ObjectNode tagged(String file) throws Exception {
        ObjectNode doc = read(file);
        ObjectNode def = (ObjectNode) doc.at("/tagPolicies/serviceDef");
        def.putArray("contextEnrichers").addObject().put("itemId", 1).put("name", "TagEnricher")
           .put("enricher", "org.apache.ranger.plugin.contextenricher.RangerTagEnricher")
           .putObject("enricherOptions")
           .put("tagRetrieverClassName", "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever");
        return doc;
    }

    private static class Validator extends RangerEmbeddedAuthorizer {
        Validator(Properties config) { super(config); }
        void prepare(RangerAuthzRequest req) throws Exception { validateRequest(req); }
        void prepare(RangerResourcePermissionsRequest req) throws Exception { validateRequest(req); }
    }

    private static Properties config() {
        Properties props = new Properties();
        props.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
        props.setProperty("ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
        props.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tag.retriever", "true");
        return props;
    }

    private static void installTags(RangerAuthzPlugin embedded) throws Exception {
        var tags = gson.fromJson(read("tags.json").toString(), ServiceTags.class);
        embedded.getPlugin().getTagEnricher().setServiceTags(tags);
    }

    private static void loadFresh(ServicePolicies input, boolean tags, JsonNode group, String stage) throws Exception {
        Properties props = config();
        var embedded = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", props);
        try {
            embedded.getPlugin().setPolicies(input);
            if (tags) installTags(embedded);
            compare(embedded, new Validator(props), group, stage);
        } finally {
            embedded.cleanup();
        }
    }

    private static void compare(RangerAuthzPlugin embedded, Validator validator, JsonNode group, String stage) throws Exception {
        var queries = group.get("queries");
        assertEquals(stage, queries.size(), group.get(stage).size());
        for (int i = 0; i < queries.size(); i++) {
            String rrn = queries.get(i).get(0).asText();
            String user = queries.get(i).get(1).asText();
            String[] parts = rrn.split(":", 2);
            ObjectNode req = mapper.createObjectNode();
            var ctx = req.putObject("context").put("serviceName", SERVICE).put("accessTime", ACCESS_TIME);
            req.putObject("user").put("name", user);
            var access = req.putObject("access");
            access.putObject("resource").put("name", rrn);
            access.putArray("permissions").add("select");

            var authz = mapper.treeToValue(req, RangerAuthzRequest.class);
            validator.prepare(authz);
            JsonNode result = mapper.valueToTree(embedded.authorize(authz, null));
            JsonNode perm = result.at("/permissions/select");

            ObjectNode aclReq = mapper.createObjectNode();
            aclReq.set("context", ctx);
            aclReq.set("resource", access.get("resource"));
            var permissions = mapper.treeToValue(aclReq, RangerResourcePermissionsRequest.class);
            validator.prepare(permissions);
            JsonNode wire = mapper.valueToTree(embedded.getResourcePermissions(permissions));

            var resource = new RangerAccessResourceImpl(Map.of(parts[0], parts[1]));
            var raw = new RangerAccessRequestImpl(resource, "select", user, Set.of(), Set.of());
            raw.setAccessTime(new Date(ACCESS_TIME));
            var engine = embedded.getPlugin();
            var mask = engine.evalDataMaskPolicies(raw, null);
            var filter = engine.evalRowFilterPolicies(raw, null);
            var acls = engine.getResourceACLs(raw);

            long[] observed = {
                perm.at("/access/policy/id").asLong(-1), perm.at("/dataMask/policy/id").asLong(-1),
                perm.at("/rowFilter/policy/id").asLong(-1), mask.getPolicyId(), filter.getPolicyId(),
                acls.getDataMasks().size(), acls.getRowFilters().size(),
                wire.at("/users/" + user + "/select/access/policy/id").asLong(-1)
            };
            String trace = stage + "/" + rrn + "/" + user;
            assertArrayEquals(trace, mapper.treeToValue(group.get(stage).get(i), long[].class), observed);
            assertEquals(trace, observed[0] >= 0 ? "ALLOW" : "DENY", result.get("decision").asText());
            if (observed[1] >= 0) {
                assertEquals(trace, "MASK_CUSTOM", perm.at("/dataMask/maskType").asText());
                assertEquals(trace, "'***'", perm.at("/dataMask/maskedValue").asText());
            }
            if (observed[2] >= 0) {
                String expected = observed[2] == 320 ? "active" : "department = 'audit'";
                assertEquals(trace, expected, perm.at("/rowFilter/filterExpr").asText());
            }
        }
    }

    @Test public void liveAndRestored() throws Exception {
        JsonNode suite = read("typed-definition-checks.json");
        JsonNode lifecycle = suite.get("lifecycle");
        Properties props = config();
        var embedded = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", props);
        var validator = new Validator(props);
        try {
            var plugin = embedded.getPlugin();
            plugin.setPolicies(gson.fromJson(tagged("full.json").toString(), ServicePolicies.class));
            installTags(embedded);
            compare(embedded, validator, lifecycle, "prior");

            var delta = gson.fromJson(tagged("audit-delta.json").toString(), ServicePolicies.class);
            delta.setPolicies(null);
            // RangerBasePlugin's cache writer applies the delta to the current engine.
            // Its getter is protected in the released plugin API.
            var getter = RangerBasePlugin.class.getDeclaredMethod("getPolicyEngine");
            getter.setAccessible(true);
            var cache = ServicePolicies.applyDelta(delta, (RangerPolicyEngineImpl) getter.invoke(plugin));
            var file = Files.createTempFile("ranger-typed-cache-", ".json");
            try {
                Files.writeString(file, gson.toJson(cache));
                plugin.setPolicies(delta);
                compare(embedded, validator, lifecycle, "live");
                loadFresh(gson.fromJson(Files.readString(file), ServicePolicies.class), true, lifecycle, "restored");
            } finally {
                Files.deleteIfExists(file);
            }
        } finally {
            embedded.cleanup();
        }

        ObjectNode full = tagged("full.json");
        ((ObjectNode) full.at("/tagPolicies/serviceDef")).remove(List.of("dataMaskDef", "rowFilterDef"));
        loadFresh(gson.fromJson(full.toString(), ServicePolicies.class), true, lifecycle, "tagDefinitionRemoved");

        for (String shape : List.of("asWritten", "missing", "null", "empty", "emptyResources", "nullResources")) {
            ObjectNode doc = read("partial-typed.json");
            ObjectNode def = (ObjectNode) doc.path("serviceDef");
            switch (shape) {
                case "missing": def.remove("dataMaskDef"); break;
                case "null": def.putNull("dataMaskDef"); break;
                case "empty": def.putObject("dataMaskDef"); break;
                case "emptyResources": def.putObject("dataMaskDef").putArray("resources"); break;
                case "nullResources": def.putObject("dataMaskDef").putNull("resources"); break;
            }
            String stage = shape.equals("asWritten") ? shape : "noMask";
            loadFresh(gson.fromJson(doc.toString(), ServicePolicies.class), false, suite.path("partial"), stage);
        }
    }
}
