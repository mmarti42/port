package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Evaluates each source address through Ranger's actual request processor and the native engine. */
final class GeoParity {
    private static final Gson JSON = new Gson();
    private static final String PROVIDER = "org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider";
    private static final String MATCHER = "org.apache.ranger.plugin.conditionevaluator.RangerSimpleMatcher";

    static void run(GreenplumParity parity) throws Exception {
        JsonObject corpus = parity.read("../apache/contextenricher/geolocation_cases.json");
        compare(parity, "stock", corpus.getAsJsonArray("definitions"), new JsonObject(), corpus.getAsJsonArray("cases"));
        for (var raw : corpus.getAsJsonArray("customData")) {
            JsonObject dataset = raw.getAsJsonObject();
            Path file = Files.createTempFile("ranger-cpp-geo-", ".csv");
            try {
                String csv = dataset.get("data").getAsString();
                Files.writeString(file, csv);
                var definition = new JsonObject();
                definition.addProperty("name", "custom");
                definition.addProperty("enricher", PROVIDER);
                definition.add("enricherOptions", JSON.toJsonTree(Map.of("FilePath", file.toString(),
                        "IPInDotFormat", dataset.get("dot").getAsString(), "ForceRead", "true")));
                var providers = new JsonArray();
                providers.add(definition);
                var materialized = new JsonObject();
                materialized.addProperty(file.toString(), csv);
                compare(parity, dataset.get("name").getAsString(), providers, materialized, dataset.getAsJsonArray("cases"));
            } finally {
                Files.deleteIfExists(file);
            }
        }
    }

    private static void compare(GreenplumParity parity, String name, JsonArray providers, JsonObject materialized,
                                JsonArray cases) throws Exception {
        JsonObject snapshot = parity.read("greenplum_conditions.json");
        JsonObject service = snapshot.getAsJsonObject("serviceDef");
        service.add("contextEnrichers", providers);
        snapshot.add("geoData", materialized);
        var originalPolicy = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
        var originalCondition = service.getAsJsonArray("policyConditions").get(0).getAsJsonObject();
        var originalRequest = GreenplumParity.fixtureQueries(snapshot).get(0).request();
        JsonArray conditions = new JsonArray();
        JsonArray policies = new JsonArray();
        List<GreenplumParity.Query> requests = new ArrayList<>();

        Map<String, Set<String>> values = new LinkedHashMap<>();
        for (var raw : cases) {
            for (var attribute : raw.getAsJsonObject().getAsJsonObject("attributes").entrySet()) {
                values.computeIfAbsent(attribute.getKey(), key -> new LinkedHashSet<>()).add(attribute.getValue().getAsString());
            }
        }
        // Build one resource per permitted attribute/value. For every address this checks both the
        // expected grant and absence of every other observed value, including unmapped addresses.
        for (var provider : providers) {
            var options = provider.getAsJsonObject().getAsJsonObject("enricherOptions");
            String prefix = options.has("geolocation.meta.prefix") ? options.get("geolocation.meta.prefix").getAsString() : "";
            for (var attribute : values.entrySet()) {
                String key = "LOCATION_" + prefix + attribute.getKey();
                JsonObject definition = originalCondition.deepCopy();
                definition.addProperty("name", key);
                definition.addProperty("itemId", conditions.size() + 1);
                definition.addProperty("evaluator", MATCHER);
                definition.add("evaluatorOptions", JSON.toJsonTree(Map.of("CONTEXT_NAME", key)));
                conditions.add(definition);
                for (String value : attribute.getValue()) {
                    String table = "region_" + policies.size();
                    var policy = originalPolicy.deepCopy();
                    policy.addProperty("id", 8100 + policies.size());
                    policy.addProperty("name", table);
                    policy.getAsJsonObject("resources").getAsJsonObject("table").add("values", JSON.toJsonTree(List.of(table)));
                    var item = policy.getAsJsonArray("policyItems").get(0).getAsJsonObject();
                    item.add("conditions", JSON.toJsonTree(List.of(Map.of("type", key, "values", List.of(value)))));
                    policies.add(policy);
                    for (var raw : cases) {
                        JsonObject test = raw.getAsJsonObject();
                        String ip = test.get("ip").getAsString();
                        var request = originalRequest.deepCopy();
                        request.remove("clientIPAddress");
                        request.addProperty("remoteIPAddress", ip);
                        request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", table);
                        var expected = test.getAsJsonObject("attributes").get(attribute.getKey());
                        boolean allowed = expected != null && value.equals(expected.getAsString());
                        requests.add(new GreenplumParity.Query(ip + "/" + key + "=" + value, request, null, allowed));
                    }
                }
            }
        }
        snapshot.add("policies", policies);
        service.add("policyConditions", conditions);
        parity.compare("geolocation/" + name, snapshot, requests, false);
    }
}
