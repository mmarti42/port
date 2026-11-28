package org.apache.ranger.plugin.policyengine;

import com.google.gson.GsonBuilder;
import org.junit.runner.JUnitCore;
import org.junit.runner.Request;
import org.junit.runner.Result;
import org.junit.runner.notification.Failure;

import java.io.IOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Observes real Ranger decisions from Apache's policy-engine fixtures. */
public final class Oracle {
    private static final List<Decision> decisions = new ArrayList<>();

    private static final class Decision {
        String suite;
        String name;
        boolean determined;
        boolean allowed;
        boolean audited;
        long policyId;
        Long policyVersion;
    }

    // The original test evaluates a suite's requests with parallelStream().
    static synchronized void capture(String resourcePath, String name, RangerAccessResult actual) {
        Decision decision = new Decision();
        decision.suite = Path.of(resourcePath).getFileName().toString();
        decision.name = name;
        decision.determined = actual.getIsAccessDetermined();
        decision.allowed = actual.getIsAllowed();
        decision.audited = actual.getIsAudited();
        decision.policyId = actual.getPolicyId();
        decision.policyVersion = actual.getPolicyVersion();
        decisions.add(decision);
    }

    private static void runSuite(Class<?> suite, String method) {
        Result result = new JUnitCore().run(Request.method(suite, method));
        for (Failure failure : result.getFailures()) {
            System.err.println(failure.getTrace());
        }
        if (!result.wasSuccessful() || result.getRunCount() != 1) {
            throw new IllegalStateException("JUnit failed in " + suite.getSimpleName() + "." + method);
        }
        System.out.println("PASS " + suite.getSimpleName() + "." + method);
    }

    public static void main(String[] args) throws IOException {
        for (String method : List.of("testPolicyEngine_PolicyPriority", "testPolicyEngine_with_roles",
                "testPolicyEngin_policyWithAdditionalResources")) {
            runSuite(TestPolicyEngine.class, method);
            runSuite(ObservedPolicyEngineTest.class, method);
        }
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumAccess");
        runSuite(org.apache.ranger.plugin.contextenricher.TestTagEnricher.class, "testTagEnricher_hive");
        runSuite(org.apache.ranger.plugin.contextenricher.TestTagEnricher.class, "testRangerTagsForEvalSort");
        runSuite(TagsOracle.class, "observeApacheTagMatches");
        runSuite(TagsOracle.class, "greenplumTagPolicies");
        for (String method : List.of("testValiditySchedulerInvalid", "testValiditySchedulerValid",
                "testValiditySchedulerApplicable")) {
            runSuite(TestPolicyEngine.class, method);
        }
        decisions.sort(Comparator.comparing((Decision d) -> d.suite).thenComparing(d -> d.name));
        Path results = Path.of("/results");
        Files.createDirectories(results);
        Path temporary = Files.createTempFile(results, "java-", ".tmp");
        try {
            try (Writer writer = Files.newBufferedWriter(temporary)) {
                new GsonBuilder().serializeNulls().disableHtmlEscaping().setPrettyPrinting()
                    .create().toJson(decisions, writer);
            }
            Files.move(temporary, results.resolve("java.json"), StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
