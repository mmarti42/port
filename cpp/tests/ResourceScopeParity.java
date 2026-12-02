package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Exercise native request element scopes and multivalued resources in the stock Greenplum-shaped PDP. */
final class ResourceScopeParity {
    private static final Gson JSON = new Gson();
    private static final String PKG = "org.apache.ranger.plugin.resourcematcher.";

    static void run(GreenplumParity parity) throws Exception {
        for (String matcher : List.of("RangerDefaultResourceMatcher","RangerPathResourceMatcher","RangerURLResourceMatcher")) {
            for (boolean recursive : List.of(false, true)) {
                if (recursive && matcher.equals("RangerDefaultResourceMatcher")) continue;
                for (String mode : List.of("wildcards","literal","separator")) {
                    if (mode.equals("separator") && !matcher.equals("RangerPathResourceMatcher")) continue;
                    compare(parity, matcher, recursive, mode);
                }
            }
        }
    }

    private static void compare(GreenplumParity parity, String matcher, boolean recursive, String mode) throws Exception {
        JsonObject snapshot = parity.read("greenplum_conditions.json");
        JsonObject definition = snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources").get(2).getAsJsonObject();
        definition.addProperty("matcher", PKG + matcher);
        definition.addProperty("recursiveSupported", true);
        definition.addProperty("excludesSupported", true);
        boolean wild = !mode.equals("literal");
        String separator = mode.equals("separator") ? "." : "/";
        definition.add("matcherOptions", JSON.toJsonTree(Map.of("wildCard", String.valueOf(wild),
                "ignoreCase", String.valueOf(wild), "pathSeparatorChar", separator)));
        var fixture = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
        var requestTemplate = GreenplumParity.fixtureQueries(snapshot).get(0).request();
        JsonArray policies = new JsonArray();
        List<GreenplumParity.Query> queries = new ArrayList<>();
        String scheme = matcher.contains("URL") ? "s3://bucket/" : "";
        var patterns = List.of("", "*", "ALPHA", "alpha/bravo", "alpha/bravo/", "alpha/bravo*",
                "*pha/bravo", "a?pha/bravo", "alpha/*/bravo", "alpha/{USER}", "*a?z", "?");
        var samples = List.of("", "*", "alph", "ALPHA", "alpha/", "alpha/b", "alpha/bravo",
                "alpha/bravo/", "alpha/bravo/next", "alpha/x/y", "q", "unmatched");
        for (String pattern : patterns) {
            String patternValue = pattern.isEmpty() || pattern.equals("*") ? pattern : scheme + pattern.replace("/", separator);
            for (boolean excludes : List.of(false, true)) {
                String db = "db" + policies.size();
                JsonObject policy = fixture.deepCopy();
                policy.addProperty("id", 10000 + policies.size());
                policy.addProperty("name", db);
                var res = policy.getAsJsonObject("resources");
                res.getAsJsonObject("database").add("values", JSON.toJsonTree(List.of(db)));
                res.add("table", JSON.toJsonTree(Map.of("values",List.of(patternValue), "isRecursive",recursive, "isExcludes",excludes)));
                policy.getAsJsonArray("policyItems").get(0).getAsJsonObject().remove("conditions");
                policies.add(policy);
                List<Object> inputs = new ArrayList<>();
                for (String sample : samples)
                    inputs.add(sample.isEmpty() || sample.equals("*") ? sample : scheme + sample.replace("/", separator));
                inputs.add(List.of());
                inputs.add(List.of("*"));
                inputs.add(List.of(scheme + "unmatched", scheme + "alpha" + separator + "bravo"));
                inputs.add(List.of(scheme + "alph", scheme + "unmatched"));
                for (String scope : List.of("SELF", "SELF_OR_PREFIX", "SELF_OR_CHILD")) {
                    for (Object value : inputs) {
                        // RangerResourceTrie.traverse() calls charAt(length - 1) for SELF_OR_CHILD.
                        // These malformed inputs have no Java decision. They are checked separately below.
                        if (scope.equals("SELF_OR_CHILD") && (value.equals("") || value.equals(List.of()))) continue;
                        JsonObject request = requestTemplate.deepCopy();
                        var elements = request.getAsJsonObject("resource").getAsJsonObject("elements");
                        elements.addProperty("database", db);
                        elements.add("table", JSON.toJsonTree(value));
                        request.add("resourceElementMatchingScopes", JSON.toJsonTree(Map.of("table",scope)));
                        queries.add(new GreenplumParity.Query(patternValue + "/excluded=" + excludes + "/" + scope, request));
                    }
                }
            }
        }
        snapshot.add("policies", policies);
        parity.compare("scope/" + matcher + "/" + recursive + "/" + mode, snapshot, queries, false);
        if (matcher.equals("RangerURLResourceMatcher") && recursive && mode.equals("literal")) {
            rejectEmptyChild(parity, snapshot, queries.get(0).request());
        }
    }

    private static void rejectEmptyChild(GreenplumParity parity, JsonObject snapshot, JsonObject template) throws Exception {
        List<String> requests = new ArrayList<>();
        for (Object empty : List.of("", List.of(), List.of(""))) {
            JsonObject request = template.deepCopy();
            request.add("resourceElementMatchingScopes", JSON.toJsonTree(Map.of("table", "SELF_OR_CHILD")));
            request.getAsJsonObject("resource").getAsJsonObject("elements").add("table", JSON.toJsonTree(empty));
            requests.add(request.toString());
            try {
                var nativeRequest = TestPolicyEngine.gsonBuilder.fromJson(request, RangerAccessRequest.class);
                parity.currentJavaEngine().evaluatePolicies(nativeRequest, 0, null);
                throw new AssertionError("Java accepted invalid empty child request " + request);
            } catch (StringIndexOutOfBoundsException expected) {
                // There is no child separator to inspect.
            }
        }
        var responses = parity.runCpp("empty child values", snapshot, requests, 1, false);
        if (responses.size() != requests.size() || responses.stream().anyMatch(line ->
                !com.google.gson.JsonParser.parseString(line).getAsJsonObject().has("error")))
            throw new AssertionError("Expected three invalid request diagnostics: " + responses);
    }
}
