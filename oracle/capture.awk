# Build an observable companion to the pinned, unchanged JUnit test class.
# Keep every upstream assertion. Observe only the ACCESS branch after auditing.
{
    gsub(/TestPolicyEngine/, "ObservedPolicyEngineTest")
    print
    if (index($0, "public class ObservedPolicyEngineTest {")) {
        print "    @Test public void testGreenplumAccess() {"
        print "        runTestsFromResourceFiles(new String[]{\"/policyengine/greenplum_access.json\"});"
        print "    }"
        generated++
    }
    if (index($0, "assertEquals(\"isAudited mismatched!")) {
        print "                Oracle.capture(testName, test.name, result);"
        observations++
    }
}
END {
    if (observations != 1 || generated != 1) exit 1
}
