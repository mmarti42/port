# Build an observable companion to the pinned, unchanged JUnit test class.
# Keep every upstream assertion. Observe only the ACCESS branch after auditing.
{
    gsub(/TestPolicyEngine/, "ObservedPolicyEngineTest")
    print
    if (index($0, "assertEquals(\"isAudited mismatched!")) {
        print "                Oracle.capture(testName, test.name, result);"
        observations++
    }
}
END {
    if (observations != 1) exit 1
}
