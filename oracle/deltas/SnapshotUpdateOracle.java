package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.apache.ranger.plugin.audit.RangerDefaultAuditHandler;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.model.RangerPolicy;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;

import java.nio.file.Files;
import java.nio.file.Path;

/** Observes the same release engine immediately before and after cloneWithDelta. */
final class SnapshotUpdateOracle {
    static void capture(String filename) throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        JsonObject source = JsonParser.parseString(Files.readString(Path.of("/fixtures/deltas", filename))).getAsJsonObject();
        var gson = TestPolicyEngine.gsonBuilder;
        ServicePolicies initial = gson.fromJson(source, ServicePolicies.class);
        if (initial.getPolicyVersion() == null) initial.setPolicyVersion(100L);
        RangerRoles roles = new RangerRoles();
        roles.setServiceName(initial.getServiceName());
        RangerPolicyEngineImpl engine = new RangerPolicyEngineImpl(initial, TestPolicyEngine.pluginContext, roles);

        RangerTagEnricher enricher = null;
        if (source.has("serviceTags")) {
            enricher = new RangerTagEnricher();
            enricher.setServiceName(initial.getServiceName());
            enricher.setServiceDef(initial.getServiceDef());
            enricher.init();
            enricher.setServiceTags(gson.fromJson(source.get("serviceTags"), ServiceTags.class));
        }
        int count = observe(filename, engine, source, "tests", initial.getServiceDef(), enricher, 0);
        ServicePolicies delta = gson.fromJson(source.get("updatedPolicies"), ServicePolicies.class);
        delta.setPolicies(null);
        delta.setServiceName(initial.getServiceName());
        delta.setServiceDef(initial.getServiceDef());
        delta.setPolicyVersion(initial.getPolicyVersion() + 1);
        RangerPolicyEngine updated = RangerPolicyEngineImpl.getPolicyEngine(engine, delta);
        if (updated == null) throw new IllegalStateException("Ranger rejected the update in " + filename);
        count = observe(filename, updated, source, "updatedTests", initial.getServiceDef(), enricher, count);
        if (source.has("reloadedAuditMode")) {
            ServicePolicies full = gson.fromJson(source, ServicePolicies.class);
            full.setPolicyVersion(delta.getPolicyVersion() + 1);
            full.setAuditMode(source.get("reloadedAuditMode").getAsString());
            var reloaded = new RangerPolicyEngineImpl(full, TestPolicyEngine.pluginContext, roles);
            observe(filename, reloaded, source, "reloadedTests", full.getServiceDef(), enricher, count);
        }
    }

    private static int observe(String filename, RangerPolicyEngine engine, JsonObject source, String stage,
                               RangerServiceDef def, RangerTagEnricher enricher, int index) {
        for (var row : source.getAsJsonArray(stage)) {
            JsonObject test = row.getAsJsonObject();
            var req = TestPolicyEngine.gsonBuilder.fromJson(test.get("request"), RangerAccessRequest.class);
            if (enricher != null) {
                ((RangerMutableResource) req.getResource()).setServiceDef(def);
                enricher.enrich(req);
            }
            RangerAccessResult result = engine.evaluatePolicies(req, RangerPolicy.POLICY_TYPE_ACCESS, new RangerDefaultAuditHandler());
            engine.evaluateAuditPolicies(result);
            Oracle.capture(filename, test.get("name").getAsString(), index++, result);
        }
        return index;
    }
}
