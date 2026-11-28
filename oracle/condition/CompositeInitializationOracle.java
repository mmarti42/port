package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.model.RangerPolicy;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class CompositeInitializationOracle {
    @Test
    public void initializedCompositeDecision() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        String source = Files.readString(Path.of("/fixtures/greenplum_composite.json"));
        Gson gson = new Gson();
        ServicePolicies policies = gson.fromJson(source, ServicePolicies.class);
        RangerPluginConfig config = new RangerPluginConfig("greenplum", policies.getServiceName(), "greenplum", null, null, null);
        RangerPolicyEngine engine = new RangerPolicyEngineImpl(policies, new RangerPluginContext(config), new RangerRoles());
        JsonObject fixture = gson.fromJson(source, JsonObject.class);

        // Establish the resource policy's item evaluators on this fresh engine.
        assertTrue(evaluate(engine, fixture, "Explicit empty list uses outer request").getIsAllowed());
        String scenario = "Ignore unless denied with a different principal";
        assertFalse(evaluate(engine, fixture, scenario).getIsAllowed());
        assertFalse(evaluate(engine, fixture, scenario).getIsAllowed());
    }

    private static RangerAccessResult evaluate(RangerPolicyEngine engine, JsonObject fixture, String name) {
        for (var test : fixture.getAsJsonArray("tests")) {
            JsonObject row = test.getAsJsonObject();
            if (name.equals(row.get("name").getAsString())) {
                RangerAccessRequest request = TestPolicyEngine.gsonBuilder.fromJson(row.get("request"), RangerAccessRequest.class);
                return engine.evaluatePolicies(request, RangerPolicy.POLICY_TYPE_ACCESS, null);
            }
        }
        throw new IllegalArgumentException("Missing composite request " + name);
    }
}
