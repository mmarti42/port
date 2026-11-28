package org.apache.ranger.plugin.policyengine;

import org.apache.ranger.plugin.audit.RangerDefaultAuditHandler;
import org.apache.ranger.plugin.model.RangerPolicy;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;

/** Evaluates each nested update in the Apache release fixture with the live Java engine. */
final class DeltaOracle {
    static void capture() throws IOException {
        String name = "test_policyengine_hdfs_incremental_delete.json";
        TestPolicyEngineForDeltas.PolicyEngineTestCase fixture;
        try (Reader in = Files.newBufferedReader(Path.of("/fixtures/deltas", name))) {
            fixture = TestPolicyEngineForDeltas.gsonBuilder.fromJson(in, TestPolicyEngineForDeltas.PolicyEngineTestCase.class);
        }
        long version = 100;
        ServicePolicies bundle = new ServicePolicies();
        bundle.setServiceName(fixture.serviceName);
        bundle.setServiceDef(fixture.serviceDef);
        bundle.setPolicyVersion(version);
        bundle.setPolicies(fixture.policies);
        RangerRoles roles = new RangerRoles();
        roles.setServiceName(fixture.serviceName);
        RangerPolicyEngineImpl engine = new RangerPolicyEngineImpl(bundle, TestPolicyEngineForDeltas.pluginContext, roles);
        int index = 0;
        for (var stage = fixture.testsInfo; stage != null; stage = stage.updatedTestsInfo) {
            for (var test : stage.tests) {
                RangerAccessResult result = engine.evaluatePolicies(test.request, RangerPolicy.POLICY_TYPE_ACCESS, new RangerDefaultAuditHandler());
                engine.evaluateAuditPolicies(result);
                Oracle.capture(name, test.name, index++, result);
            }
            if (stage.updatedPolicies != null) {
                ServicePolicies delta = new ServicePolicies();
                delta.setServiceName(fixture.serviceName);
                delta.setServiceDef(fixture.serviceDef);
                delta.setPolicyVersion(++version);
                delta.setPolicies(null);
                delta.setPolicyDeltas(stage.updatedPolicies.policyDeltas);
                engine = (RangerPolicyEngineImpl) RangerPolicyEngineImpl.getPolicyEngine(engine, delta);
                if (engine == null) {
                    throw new IllegalStateException("Java could not install delta for version " + version);
                }
            }
        }
    }
}
