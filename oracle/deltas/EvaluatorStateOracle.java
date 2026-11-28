package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;
import static org.junit.Assert.*;

/** Compare a live repository with its clones, including the identity of typed evaluators. */
public class EvaluatorStateOracle {
    private static JsonObject read(String name) throws Exception {
        return JsonParser.parseString(Files.readString(Path.of("/fixtures/evaluator-state", name))).getAsJsonObject();
    }

    private static RangerTagEnricher tagEnricher(ServicePolicies full) throws Exception {
        var enricher = new RangerTagEnricher();
        enricher.setServiceName(full.getServiceName());
        enricher.setServiceDef(full.getServiceDef());
        enricher.init();
        enricher.setServiceTags(TestPolicyEngine.gsonBuilder.fromJson(read("tags.json"), ServiceTags.class));
        return enricher;
    }

    @Test public void auditAndTagAssociationAfterCacheRestore() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var gson = TestPolicyEngine.gsonBuilder;
        var full = gson.fromJson(read("audit-full.json"), ServicePolicies.class);
        RangerRoles roles = new RangerRoles();
        roles.setServiceName(full.getServiceName());
        var old = new RangerPolicyEngineImpl(full, TestPolicyEngine.pluginContext, roles);
        var update = gson.fromJson(read("audit-delta.json"), ServicePolicies.class);
        update.setPolicies(null);
        var expanded = ServicePolicies.applyDelta(update, old);
        assertEquals("audit-all", expanded.getTagPolicies().getAuditMode());
        assertNull(expanded.getTagPolicies().getServiceConfig());
        var cloned = RangerPolicyEngineImpl.getPolicyEngine(old, update);
        assertNotNull(cloned);
        var restored = new RangerPolicyEngineImpl(expanded, TestPolicyEngine.pluginContext, roles);
        var enricher = tagEnricher(full);
        var checks = read("audit-checks.json");
        Map<String, RangerPolicyEngine> stages = Map.of("prior", old, "cloned", cloned, "restored", restored);
        for (var stage : stages.entrySet()) {
            var queries = checks.getAsJsonArray("queries");
            var expected = checks.getAsJsonArray(stage.getKey());
            for (int i = 0; i < queries.size(); i++) {
                var query = queries.get(i).getAsJsonObject();
                var db = query.get("database").getAsString();
                var resource = new RangerAccessResourceImpl(Map.of("database", db));
                resource.setServiceDef(full.getServiceDef());
                var req = new RangerAccessRequestImpl(resource, "select", query.get("user").getAsString(), Set.of(), Set.of());
                req.setAccessTime(new Date());
                enricher.enrich(req);
                var result = stage.getValue().evaluatePolicies(req, 0, null);
                stage.getValue().evaluateAuditPolicies(result);
                var want = expected.get(i).getAsJsonObject();
                assertEquals(stage.getKey() + "/" + db, want.get("id").getAsLong(), result.getPolicyId());
                assertEquals(stage.getKey() + "/" + db, want.get("audited").getAsBoolean(), result.getIsAudited());
            }
        }
    }

    @Test public void definitionInDeltaAndCache() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var gson = TestPolicyEngine.gsonBuilder;
        var full = read("full.json");
        var delta = read("schema.json");
        RangerRoles roles = new RangerRoles();
        roles.setServiceName(full.get("serviceName").getAsString());
        var old = new RangerPolicyEngineImpl(gson.fromJson(full, ServicePolicies.class), TestPolicyEngine.pluginContext, roles);
        ServicePolicies update = gson.fromJson(delta, ServicePolicies.class);
        update.setPolicies(null);
        var expanded = ServicePolicies.applyDelta(update, old);
        var cloned = RangerPolicyEngineImpl.getPolicyEngine(old, update);
        assertNotNull(cloned);
        var reloaded = new RangerPolicyEngineImpl(expanded, TestPolicyEngine.pluginContext, roles);
        var checks = read("schema-checks.json");
        Map<String, RangerPolicyEngine> stages = Map.of("prior", old, "cloned", cloned, "restored", reloaded);
        for (var stage : stages.entrySet()) {
            var expected = checks.getAsJsonArray(stage.getKey());
            var databases = checks.getAsJsonArray("databases");
            for (int i = 0; i < databases.size(); i++) {
                var db = databases.get(i).getAsString();
                var resource = new RangerAccessResourceImpl(Map.of("database", db));
                var req = new RangerAccessRequestImpl(resource, "select", "reader", Set.of(), Set.of());
                var result = stage.getValue().evaluatePolicies(req, 0, null);
                assertEquals(stage.getKey() + "/" + db, expected.get(i).getAsLong(), result.getPolicyId());
                assertEquals(db, expected.get(i).getAsLong() >= 0, result.getIsAllowed());
            }
        }
        delta.getAsJsonArray("policyDeltas").get(0).getAsJsonObject().addProperty("changeType", 3);
        update = gson.fromJson(delta, ServicePolicies.class);
        update.setPolicies(null);
        assertNull(RangerPolicyEngineImpl.getPolicyEngine(old, update));
        delta.add("policyDeltas", new JsonArray());
        delta.remove("securityZones");
        update = gson.fromJson(delta, ServicePolicies.class);
        update.setPolicies(null);
        assertNull("empty delta without zones", RangerPolicyEngineImpl.getPolicyEngine(old, update));
    }

    @Test public void unchangedEvaluatorState() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var gson = TestPolicyEngine.gsonBuilder;
        JsonObject cases = read("checks.json"), full = read("full.json");
        RangerRoles roles = new RangerRoles();
        roles.setServiceName(full.get("serviceName").getAsString());
        RangerTagEnricher enricher = tagEnricher(gson.fromJson(full, ServicePolicies.class));
        RangerPolicyEngineImpl engine = null;
        List<String> failures = new ArrayList<>();
        int decisions = 0, identities = 0;
        for (JsonElement element : cases.getAsJsonArray("stages")) {
            JsonObject stage = element.getAsJsonObject();
            String filename = stage.get("input").getAsString();
            JsonObject input = read(filename);
            ServicePolicies policies = gson.fromJson(input, ServicePolicies.class);
            if (stage.has("version")) policies.setPolicyVersion(stage.get("version").getAsLong());
            Map<Long, Object> previous = engine == null ? Map.of() : evaluators(full, engine.getPolicyEngine());
            Set<Long> changed = new HashSet<>();
            if (input.has("policyDeltas")) {
                policies.setPolicies(null);
                addChanges(changed, input.getAsJsonArray("policyDeltas"));
                for (var zone : input.getAsJsonObject("securityZones").entrySet()) {
                    addChanges(changed, zone.getValue().getAsJsonObject().getAsJsonArray("policyDeltas"));
                }
                engine = (RangerPolicyEngineImpl) RangerPolicyEngineImpl.getPolicyEngine(engine, policies);
                assertNotNull("delta " + filename, engine);
            } else {
                changed.addAll(previous.keySet());
                engine = new RangerPolicyEngineImpl(policies, TestPolicyEngine.pluginContext, roles);
            }
            for (var entry : evaluators(full, engine.getPolicyEngine()).entrySet()) {
                assertNotNull("active evaluator " + entry.getKey(), entry.getValue());
                if (previous.containsKey(entry.getKey())) {
                    assertEquals(filename + " evaluator " + entry.getKey(),
                                 changed.contains(entry.getKey()), previous.get(entry.getKey()) != entry.getValue());
                    identities++;
                }
            }
            for (var row : stage.getAsJsonArray("checks")) {
                var check = row.getAsJsonArray();
                String name = check.get(0).getAsString();
                JsonObject query = cases.getAsJsonObject("queries").getAsJsonObject(name);
                var resource = new RangerAccessResourceImpl(Map.of("database", query.get("database").getAsString()));
                resource.setServiceDef(policies.getServiceDef());
                var req = new RangerAccessRequestImpl(resource, query.get("permission").getAsString(),
                                                     query.get("user").getAsString(), Set.of(), Set.of());
                req.setAccessTime(new Date());
                enricher.enrich(req);
                var actual = engine.evaluatePolicies(req, query.get("policyType").getAsInt(), null);
                long expected = check.get(1).getAsLong();
                if (actual.getPolicyId() != expected || actual.getIsAllowed() != (expected >= 0)) {
                    failures.add(filename + "/" + name + " expected " + expected + ", got " + actual.getPolicyId() + " allowed=" + actual.getIsAllowed());
                }
                decisions++;
            }
        }
        assertTrue(String.join("\n", failures), failures.isEmpty());
        System.out.println("Evaluator state: " + decisions + " decisions, " + identities + " evaluator identity checks");
    }

    private static void addChanges(Set<Long> changed, JsonArray deltas) {
        for (var change : deltas) changed.add(change.getAsJsonObject().getAsJsonObject("policy").get("id").getAsLong());
    }

    private static Map<Long, Object> evaluators(JsonObject full, PolicyEngine engine) {
        Map<Long, Object> result = new HashMap<>();
        collect(result, full, engine.getPolicyRepository());
        collect(result, full.getAsJsonObject("tagPolicies"), engine.getTagPolicyRepository());
        for (var zone : full.getAsJsonObject("securityZones").entrySet()) {
            collect(result, zone.getValue().getAsJsonObject(), engine.getZonePolicyRepositories().get(zone.getKey()));
        }
        return result;
    }

    private static void collect(Map<Long, Object> result, JsonObject source, RangerPolicyRepository repo) {
        for (var policy : source.getAsJsonArray("policies")) {
            long id = policy.getAsJsonObject().get("id").getAsLong();
            result.put(id, repo.getPolicyEvaluator(id));
        }
    }
}
