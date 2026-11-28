# Build an observable companion to the pinned, unchanged JUnit test class.
# Observe each policy type after the original assertions and audit processing.
{
    gsub(/TestPolicyEngine/, "ObservedPolicyEngineTest")
    print
    if (index($0, "public class ObservedPolicyEngineTest {")) {
        print "    @Test public void testGreenplumAccess() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_access.json\"});"
        print "    }"
        print "    @Test public void testGreenplumConditions() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_conditions.json\"});"
        print "    }"
        print "    @Test public void testGreenplumMatchers() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_matchers.json\"});"
        print "    }"
        generated++
    }
    if (index($0, "assertEquals(\"isAudited mismatched!")) {
        print "                Oracle.capture(testName, test.name, tests.indexOf(test), result);"
        observations++
    }
    if (index($0, "assertEquals(\"policyId mismatched! - \" + test.name, expected.getPolicyId(), result.getPolicyId())")) {
        print "                Oracle.capture(testName, test.name, tests.indexOf(test), result);"
        transformObservations++
    }
}
END {
    if (observations != 1 || generated != 1 || transformObservations != 2) exit 1
}
