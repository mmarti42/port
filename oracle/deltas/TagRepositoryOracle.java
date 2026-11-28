package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;
import static org.junit.Assert.*;

/** Observe the release repository's lifecycle independently of how tag assignments arrive. */
public class TagRepositoryOracle {
    private static JsonObject read(String file) throws Exception {
        return JsonParser.parseString(Files.readString(Path.of("/fixtures/evaluator-state", file))).getAsJsonObject();
    }

    @Test public void tagAssignmentsFollowEnricherOwner() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var gson = TestPolicyEngine.gsonBuilder;
        var tags = gson.fromJson(read("tags.json"), ServiceTags.class);
        for (boolean disabled : new boolean[]{false, true}) {
            for (boolean onResource : new boolean[]{false, true}) {
                var full = read("full.json");
                var service = onResource ? full : full.getAsJsonObject("tagPolicies");
                var enrichers = JsonParser.parseString("[{\"name\":\"Tags\",\"enricher\":\"org.apache.ranger.plugin.contextenricher.RangerTagEnricher\",\"enricherOptions\":{\"tagRetrieverClassName\":\"org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever\"}}]");
                service.getAsJsonObject("serviceDef").add("contextEnrichers", enrichers);
                var policies = gson.fromJson(full, ServicePolicies.class);
                var props = new Properties();
                props.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tagpolicy.evaluation", Boolean.toString(disabled));
                props.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tag.retriever", "true");
                var context = new RangerPluginContext(new RangerPluginConfig("greenplum", "gpdb_dev", "greenplum", props));
                var engine = new RangerPolicyEngineImpl(policies, context, new RangerRoles());
                var resource = new RangerAccessResourceImpl(Map.of("database", "classified"));
                resource.setServiceDef(policies.getServiceDef());
                var request = new RangerAccessRequestImpl(resource, "select", "tag_reader", Set.of(), Set.of());
                int providers = 0;
                var active = engine.getPolicyEngine().getAllContextEnrichers();
                if (active != null) {
                    for (var provider : active) {
                        if (provider instanceof RangerTagEnricher) {
                            var enricher = (RangerTagEnricher) provider;
                            enricher.setServiceTags(tags);
                            enricher.enrich(request);
                            providers++;
                        }
                    }
                }
                boolean assigned = onResource || !disabled;
                assertEquals(assigned ? 1 : 0, providers);
                var assignments = RangerAccessRequestUtil.getRequestTagsFromContext(request.getContext());
                assertEquals(assigned ? 1 : 0, assignments == null ? 0 : assignments.size());
                assertEquals(disabled ? -1L : 2200L, engine.evaluatePolicies(request, 0, null).getPolicyId());
                engine.getPolicyEngine().preCleanup(true);
            }
        }
    }

    @Test public void repositoryTransitions() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var gson = TestPolicyEngine.gsonBuilder;
        var full = read("full.json");
        var roles = new RangerRoles();
        roles.setServiceName("gpdb_dev");
        var tagEnricher = new RangerTagEnricher();
        tagEnricher.setServiceName("gpdb_dev");
        var original = gson.fromJson(full, ServicePolicies.class);
        tagEnricher.setServiceDef(original.getServiceDef());
        tagEnricher.init();
        tagEnricher.setServiceTags(gson.fromJson(read("tags.json"), ServiceTags.class));
        try {
            for (boolean disabled : new boolean[]{false, true}) {
                var props = new Properties();
                props.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tagpolicy.evaluation", Boolean.toString(disabled));
                var context = new RangerPluginContext(new RangerPluginConfig("greenplum", "gpdb_dev", "greenplum", props));
                assertEquals(disabled, context.getConfig().getPolicyEngineOptions().disableTagPolicyEvaluation);
                for (var scenario : read("tag-repository.json").getAsJsonArray("scenarios")) {
                    String name = scenario.getAsJsonObject().get("header").getAsString();
                    var policies = full.deepCopy();
                    var tag = policies.getAsJsonObject("tagPolicies");
                    switch (name) {
                        case "absent": policies.remove("tagPolicies"); break;
                        case "empty-name": tag.addProperty("serviceName", ""); break;
                        case "no-name": tag.remove("serviceName"); break;
                        case "space-name": tag.addProperty("serviceName", " "); break;
                        case "no-definition": tag.remove("serviceDef"); break;
                    }
                    var engine = new RangerPolicyEngineImpl(gson.fromJson(policies, ServicePolicies.class), context, roles);
                    var stages = scenario.getAsJsonObject().getAsJsonArray("stages");
                    int version = 4;
                    for (var stage : stages) {
                        var step = stage.getAsJsonObject();
                        String op = step.get("operation").getAsString();
                        if (!op.equals("full")) {
                            var change = read("audit-delta.json");
                            change.addProperty("policyVersion", ++version);
                            change.add("serviceDef", full.get("serviceDef").deepCopy());
                            change.getAsJsonObject("tagPolicies").add("serviceDef", full.getAsJsonObject("tagPolicies").get("serviceDef").deepCopy());
                            if (op.equals("resource-no-tag")) {
                                change.remove("tagPolicies");
                            } else if (!op.equals("resource")) {
                                var deltas = new JsonArray();
                                int kind = op.equals("create") ? 0 : op.equals("update") ? 1 : 2;
                                for (var policy : full.getAsJsonObject("tagPolicies").getAsJsonArray("policies")) {
                                    var delta = new JsonObject();
                                    delta.addProperty("id", version * 100L + deltas.size());
                                    delta.addProperty("changeType", kind);
                                    delta.add("policy", policy.deepCopy());
                                    deltas.add(delta);
                                }
                                change.add("policyDeltas", deltas);
                            }
                            var incoming = gson.fromJson(change, ServicePolicies.class);
                            incoming.setPolicies(null);
                            var cache = ServicePolicies.applyDelta(incoming, engine);
                            var cold = new RangerPolicyEngineImpl(cache, context, roles);
                            observe(name + "/" + disabled + "/" + op + "/cache", cold, tagEnricher, original, step, disabled, true);
                            engine = (RangerPolicyEngineImpl)RangerPolicyEngineImpl.getPolicyEngine(engine, incoming);
                            assertNotNull(engine);
                        }
                        observe(name + "/" + disabled + "/" + op, engine, tagEnricher, original, step, disabled, false);
                    }
                }
            }
        } finally {
            tagEnricher.preCleanup();
        }
    }

    private static void observe(String name, RangerPolicyEngineImpl engine, RangerTagEnricher enricher,
                                ServicePolicies full, JsonObject step, boolean disabled, boolean cold) {
        boolean present = engine.getPolicyEngine().getTagPolicyRepository() != null;
        String expected = step.getAsJsonArray(disabled ? "disabled" : "enabled").get(cold ? 1 : 0).getAsString();
        assertEquals(name + "/repository", !expected.equals("absent"), present);
        for (int type = 0; type < 3; type++) {
            var resource = new RangerAccessResourceImpl(Map.of("database", "classified"));
            resource.setServiceDef(full.getServiceDef());
            var req = new RangerAccessRequestImpl(resource, "select", "tag_reader", Set.of(), Set.of());
            req.setAccessTime(new Date());
            enricher.enrich(req);
            var result = engine.evaluatePolicies(req, type, null);
            boolean matched = expected.equals("matched");
            assertEquals(name + "/policy-" + type, matched ? 2200L + type : -1L, result.getPolicyId());
            assertEquals(name + "/allowed-" + type, matched, result.getIsAllowed());
        }
    }
}
