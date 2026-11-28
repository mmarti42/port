# Build an observable companion to the pinned, unchanged JUnit test class.
# Observe each policy type after the original assertions and audit processing.
{
    gsub(/TestPolicyEngine/, "ObservedPolicyEngineTest")
    if (index($0, "tests.parallelStream().forEach(test -> {")) {
        # The original Apache fixtures keep their parallel evaluation. Our
        # composite fixture checks an optimized evaluator after its first use.
        sub(/tests\.parallelStream\(\)/, "(testName.endsWith(\"/greenplum_composite.json\") ? tests.stream() : tests.parallelStream())")
        orderedComposite++
    }
    if (index($0, "runTestCaseTests(updatedPolicyEngine,")) {
        print "            observationOffset = testCase.tests.size();"
        stageOffsets++
    }
    print
    if (index($0, "public class ObservedPolicyEngineTest {")) {
        print "    private int observationOffset;"
        print "    @Test public void testGreenplumAccess() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_access.json\"});"
        print "    }"
        print "    @Test public void testGreenplumConditions() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_conditions.json\"});"
        print "    }"
        print "    @Test public void testGreenplumMatchers() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_matchers.json\"});"
        print "    }"
        print "    @Test public void testGreenplumComposite() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_composite.json\"});"
        print "    }"
        print "    @Test public void testGreenplumPrograms() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_programs.json\"});"
        print "    }"
        print "    @Test public void testGreenplumEvaluatorOrder() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_evaluator_order.json\"});"
        print "    }"
        generated++
    }
    if (index($0, "assertEquals(\"isAudited mismatched!")) {
        print "                Oracle.capture(testName, test.name, observationOffset + tests.indexOf(test), result);"
        observations++
    }
    if (index($0, "assertEquals(\"policyId mismatched! - \" + test.name, expected.getPolicyId(), result.getPolicyId())")) {
        print "                Oracle.capture(testName, test.name, observationOffset + tests.indexOf(test), result);"
        transformObservations++
    }
}
END {
    if (observations != 1 || generated != 1 || transformObservations != 2 || orderedComposite != 1 || stageOffsets != 1) exit 1
}
