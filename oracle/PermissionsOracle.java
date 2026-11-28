package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.gson.Gson;
import org.apache.ranger.authz.model.RangerAccessContext;
import org.apache.ranger.authz.model.RangerResourceInfo;
import org.apache.ranger.authz.model.RangerResourcePermissions;
import org.apache.ranger.authz.model.RangerResourcePermissionsRequest;
import org.apache.ranger.authz.util.RangerResourceNameParser;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerResourceACLs;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

/** Invokes both released API layers; only the shape of the raw observation is normalized. */
public final class PermissionsOracle {
    static final ObjectMapper mapper = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    static final Path fixtures = Path.of("/fixtures");
    static final Gson gson = new Gson();

    // RangerEmbeddedAuthorizer validates/defaults context and resource before
    // entering RangerAuthzPlugin. Use the genuine implementation in this harness.
    static final class Validator extends RangerEmbeddedAuthorizer {
        Validator(Properties config) { super(config); }
        void prepare(RangerResourcePermissionsRequest r) throws Exception { validateRequest(r); }
    }

    @Test
    public void resourcePermissions() throws Exception {
        ArrayNode observations = mapper.createArrayNode();
        for (JsonNode suite : mapper.readTree(fixtures.resolve("acl/cases.json").toFile())) {
            String snapshot = suite.get("snapshot").asText();
            ObjectNode document = (ObjectNode) mapper.readTree(fixtures.resolve(snapshot).toFile());
            JsonNode tags = suite.has("tags") ? mapper.readTree(fixtures.resolve(suite.get("tags").asText()).toFile()) : document.get("serviceTags");
            if (suite.has("greenplumSnapshot")) {
                // Use the original Apache resources, all policies and all tag assignments.
                // Only the component name and the identifiers referring to it are adapted.
                assertEquals(1, document.path("testCases").size());
                var test = document.path("testCases").get(0);
                assertEquals("Test-ACL-Provider-DataMask", test.path("name").asText());
                document = (ObjectNode) test.get("servicePolicies");
                var def = (ObjectNode) document.get("serviceDef");
                String component = def.get("name").asText();
                def.put("name", "greenplum").put("updateTime", "2025-07-19T00:00:03Z");
                ObjectNode tagPolicies = (ObjectNode) document.get("tagPolicies");
                // The qualified names occur in service access definitions,
                // implied grants, and policy-item access lists.
                String serialized = mapper.writeValueAsString(tagPolicies);
                tagPolicies = (ObjectNode) mapper.readTree(serialized.replace("\"" + component + ":", "\"greenplum:"));
                ((ObjectNode) tagPolicies.get("serviceDef")).put("updateTime", "2025-07-19T00:00:03Z");
                document.set("tagPolicies", tagPolicies);
                ((ObjectNode) tags).put("serviceName", document.get("serviceName").asText());
                document.set("serviceTags", tags);
                mapper.writeValue(Path.of("/results", suite.get("greenplumSnapshot").asText()).toFile(), document);
            }
            // Feed the same offline tags as Store.InstallDocuments through the real tag enricher.
            if (tags != null && document.has("tagPolicies")) {
                ObjectNode tagDef = (ObjectNode) document.path("tagPolicies").get("serviceDef");
                if (!tagDef.has("contextEnrichers")) {
                    tagDef.putArray("contextEnrichers").addObject().put("itemId", 1).put("name", "TagEnricher")
                        .put("enricher", "org.apache.ranger.plugin.contextenricher.RangerTagEnricher")
                        .putObject("enricherOptions").put("tagRetrieverClassName", "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever");
                }
            }
            ServicePolicies policies = gson.fromJson(document.toString(), ServicePolicies.class);
            String service = policies.getServiceName();
            String type = policies.getServiceDef().getName();
            Properties config = new Properties();
            String prefix = "ranger.plugin." + type + ".policyengine.option.disable.";
            config.setProperty(prefix + "policy.refresher", "true");
            config.setProperty(prefix + "tag.retriever", "true");
            config.setProperty("ranger.authz.service." + service + ".servicetype",type);
            Validator validator = new Validator(config);
            RangerAuthzPlugin embedded = new RangerAuthzPlugin(type, service, type, config);
            try {
                RangerBasePlugin plugin = embedded.getPlugin();
                plugin.setPolicies(policies);
                plugin.setRoles(new RangerRoles());
                if (tags != null) {
                    assertNotNull(snapshot + " tag enricher", plugin.getTagEnricher());
                    plugin.getTagEnricher().setServiceTags(gson.fromJson(tags.toString(), ServiceTags.class));
                }
                JsonNode tests;
                if (suite.has("apacheExpected")) {
                    tests = mapper.readTree(fixtures.resolve(suite.get("apacheExpected").asText()).toFile());
                } else if (suite.has("cases")) {
                    tests = suite.get("cases");
                } else {
                    ArrayNode inputs = mapper.createArrayNode();
                    for (JsonNode name : suite.get("resources")) {
                        ObjectNode test = inputs.addObject();
                        test.putObject("resource").put("name", name.asText());
                        test.putObject("context").put("serviceName", service).put("accessTime", suite.path("accessTime").asLong(1738368000000L));
                    }
                    tests = inputs;
                }
                for (JsonNode test : tests) {
                    var info = mapper.treeToValue(test.get("resource"), RangerResourceInfo.class);
                    var context = mapper.treeToValue(test.get("context"), RangerAccessContext.class);
                    var request = new RangerResourcePermissionsRequest(info, context);
                    validator.prepare(request);
                    var wire = embedded.getResourcePermissions(request);
                    if (test.has("permissions")) {
                        assertEquals("Apache embedded fixture " + info.getName(),
                            mapper.treeToValue(test.get("permissions"), RangerResourcePermissions.class), wire);
                    }
                    var name = info.getName().split(":",2);
                    String template = plugin.getServiceDefHelper().getRrnTemplate(name[0]);
                    Map elements = new RangerResourceNameParser(template).parseToMap(name[1]);
                    var rawRequest = new RangerAccessRequestImpl();
                    rawRequest.setResource(new RangerAccessResourceImpl(elements));
                    rawRequest.setAccessTime(new Date(context.getAccessTime()));
                    RangerResourceACLs raw = plugin.getResourceACLs(rawRequest);
                    ObjectNode row = observations.addObject();
                    row.put("snapshot", snapshot);
                    row.set("request", test.deepCopy());
                    row.set("permissions", mapper.valueToTree(wire));
                    ObjectNode acl = row.putObject("acls");
                    acl.set("users", principal(raw.getUserACLs()));
                    acl.set("groups", principal(raw.getGroupACLs()));
                    acl.set("roles", principal(raw.getRoleACLs()));
                    ArrayNode masks = acl.putArray("dataMasks");
                    raw.getDataMasks().forEach(mask -> {
                        ObjectNode item = typed(masks,mask.getUsers(),mask.getGroups(),mask.getRoles(),mask.getAccessTypes(),mask.getIsConditional());
                        ObjectNode data = item.putObject("maskInfo");
                        data.put("dataMaskType", mask.getMaskInfo().getDataMaskType());
                        data.put("conditionExpr", mask.getMaskInfo().getConditionExpr());
                        data.put("valueExpr", mask.getMaskInfo().getValueExpr());
                    });
                    ArrayNode filters = acl.putArray("rowFilters");
                    raw.getRowFilters().forEach(filter -> {
                        ObjectNode item = typed(filters,filter.getUsers(),filter.getGroups(),filter.getRoles(),filter.getAccessTypes(),filter.getIsConditional());
                        item.putObject("filterInfo").put("filterExpr",filter.getFilterInfo().getFilterExpr());
                    });
                }
            } finally {
                embedded.cleanup();
            }
        }
        Files.createDirectories(Path.of("/results"));
        mapper.writerWithDefaultPrettyPrinter().writeValue(Path.of("/results/java-acls.json").toFile(), observations);
    }

    static ObjectNode principal(Map<String,Map<String,RangerResourceACLs.AccessResult>> entries) {
        ObjectNode out = mapper.createObjectNode();
        entries.forEach((name, rights) -> {
            ObjectNode permissions = out.putObject(name);
            rights.forEach((key, r) -> {
                ObjectNode row = permissions.putObject(key);
                row.put("result",r.getResult()).put("isFinal",r.getIsFinal());
                row.put("policyId",r.getPolicy().getId()).put("policyVersion",r.getPolicy().getVersion());
            });
        });
        return out;
    }

    static ObjectNode typed(ArrayNode items, Set<String> users, Set<String> groups, Set<String> roles, Set<String> accesses, boolean conditional) {
        ObjectNode item = items.addObject().put("isConditional",conditional);
        item.set("users",mapper.valueToTree(new TreeSet<>(users)));
        item.set("groups",mapper.valueToTree(new TreeSet<>(groups)));
        item.set("roles",mapper.valueToTree(new TreeSet<>(roles)));
        item.set("accessTypes",mapper.valueToTree(new TreeSet<>(accesses)));
        return item;
    }
}
