package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Feeds the same materialized user store and service settings to both native PDPs. */
final class IdentityParity {
    private static final Map<String, String> SETTINGS = Map.of(
            "ConvertEmailToUsername", "convert.emailToUser", "NameTransformation", "supports.name.transformation",
            "UseRangerGroups", "use.rangerGroups", "UseOnlyRangerGroups", "use.only.rangerGroups");

    static void run(GreenplumParity runner) throws Exception {
        JsonObject corpus = runner.read("requestprocessor/principal_mapping.json");
        for (var item : corpus.getAsJsonArray("profiles")) {
            JsonObject profile = item.getAsJsonObject();
            JsonObject snapshot = corpus.getAsJsonObject("service").deepCopy();
            // Both engines take the materialized store. The admin retriever and its refresh thread
            // belong to the plugin transport, outside the in-process decision being compared.
            snapshot.getAsJsonObject("serviceDef").remove("contextEnrichers");
            snapshot.add("userStore", corpus.getAsJsonObject("stores").get(profile.get("store").getAsString()));
            snapshot.add("roles", corpus.get("roles"));
            snapshot.add("serviceConfig", profile.get("serviceConfig"));
            JsonObject config = new JsonObject();
            profile.getAsJsonObject("options").entrySet().forEach(entry -> {
                if (SETTINGS.containsKey(entry.getKey()))
                    config.add("ranger.plugin.greenplum." + SETTINGS.get(entry.getKey()), entry.getValue());
            });
            snapshot.add("pluginConfig", config);
            List<GreenplumParity.Query> cases = new ArrayList<>();
            List<JsonObject> errors = new ArrayList<>();
            for (var test : profile.getAsJsonArray("tests")) {
                JsonObject row = test.getAsJsonObject();
                JsonObject elements = new JsonObject(), resource = new JsonObject(), request = new JsonObject();
                elements.add("database", row.get("database"));
                resource.add("elements", elements);
                request.add("resource", resource);
                request.add("user", row.get("user"));
                request.add("userGroups", row.has("groups") ? row.get("groups") : new JsonArray());
                request.addProperty("accessType", "select");
                if (row.has("error") && row.get("error").getAsBoolean()) errors.add(request);
                else cases.add(new GreenplumParity.Query(row.toString(), request));
            }
            String name = "principal/" + profile.get("name").getAsString();
            if (!cases.isEmpty()) runner.compare(name, snapshot, cases, false);
            if (errors.isEmpty()) continue;
            List<String> actual = runner.runCpp(name, snapshot, errors.stream().map(Object::toString).toList(), 1, false);
            RangerPolicyEngine engine = runner.currentJavaEngine();
            for (int i = 0; i < errors.size(); i++) {
                var request = TestPolicyEngine.gsonBuilder.fromJson(errors.get(i), RangerAccessRequest.class);
                try {
                    engine.evaluatePolicies(request, 0, null);
                    throw new AssertionError(name + " expected upstream mapper error");
                } catch (NullPointerException expected) {
                    if (!JsonParser.parseString(actual.get(i)).getAsJsonObject().has("error"))
                        throw new AssertionError(name + " expected native mapper error");
                }
            }
            System.out.printf("%s: %d matching mapper errors%n", name, errors.size());
        }
    }
}
