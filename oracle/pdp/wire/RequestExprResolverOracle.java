package org.apache.ranger.plugin.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.ComparisonFailure;
import org.junit.runner.JUnitCore;

import java.io.File;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** Exercises the unmodified upstream test and compares every input on the release Rhino engine. */
public class RequestExprResolverOracle {
    public static void main(String[] args) throws Exception {
        var json = new ObjectMapper();
        var rows = json.readTree(new File(args[0]));
        var request = new RangerRequestExprResolverTest().createRequest(List.of("PII", "PCI"));
        Set<String> versionDifferences = new HashSet<>();
        for (var row : rows) {
            String source = row.get("template").asText();
            String expected = row.has("rhino") ? row.get("rhino").asText() : row.get("upstream").asText();
            check(source, expected, new RangerRequestExprResolver(source, null).resolveExpressions(request));
            if (row.has("rhino")) {
                versionDifferences.add(source);
            }
        }
        // The original method stops at the first divergent assertion. HashMap iteration
        // order is immaterial as long as that assertion is one of the four measured above.
        var junit = JUnitCore.runClasses(RangerRequestExprResolverTest.class);
        if (rows.size() != 45 || versionDifferences.size() != 4 || junit.getRunCount() != 1 ||
                junit.getFailureCount() != 1 ||
                !(junit.getFailures().get(0).getException() instanceof ComparisonFailure failure) ||
                !"".equals(failure.getExpected()) || !"undefined".equals(failure.getActual()) ||
                versionDifferences.stream().noneMatch(expr -> failure.getMessage().startsWith(expr + " expected:"))) {
            throw new AssertionError("Unexpected Apache resolver test result: " + junit.getFailures());
        }
        System.out.printf("Apache resolver: %d/%d original expectations match Rhino; %d/%d release outputs verified%n",
                rows.size() - versionDifferences.size(), rows.size(), rows.size(), rows.size());
        JsonNode completions = json.readTree(new File(args[1]));
        for (var row : completions) {
            String source = row.get("template").asText();
            String actual = new RangerRequestExprResolver(source, null).resolveExpressions(request);
            if (row.has("javaType")) {
                // String.valueOf(NativeArray) contains the JVM object's identity hash.
                if (!actual.matches("A" + Pattern.quote(row.get("javaType").asText()) + "@[0-9a-f]+B")) {
                    throw new AssertionError(source + " returned " + actual);
                }
            } else {
                check(source, row.get("expected").asText(), actual);
            }
        }
        System.out.printf("Rhino expression-statement completion: %d resolver results verified%n", completions.size());
    }

    private static void check(String source, String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError(source + ": expected '" + expected + "', got '" + actual + "'");
        }
    }
}
