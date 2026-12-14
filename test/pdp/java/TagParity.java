package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.util.ServiceTags;
import java.util.ArrayList;
import java.util.List;

/** Installs full tag assignments into the release RangerTagEnricher used by the Java oracle. */
final class TagParity {
    private final RangerTagEnricher enricher = new RangerTagEnricher();
    private final RangerServiceDef def;

    TagParity(JsonObject snapshot) {
        Gson gson = new Gson();
        def = gson.fromJson(snapshot.get("serviceDef"), RangerServiceDef.class);
        ServiceTags tags = gson.fromJson(snapshot.get("serviceTags"), ServiceTags.class);
        enricher.setServiceDef(def);
        enricher.setServiceName(snapshot.get("serviceName").getAsString());
        enricher.init();
        enricher.setServiceTags(tags);
    }

    void enrich(RangerAccessRequest request) {
        ((RangerMutableResource) request.getResource()).setServiceDef(def);
        enricher.enrich(request);
    }

    // A snapshot can supply ready assignments without declaring a retriever.
    // Actual declared enrichers are initialized and populated inside javaEngine.
    static TagParity offlineSource(JsonObject snapshot) {
        JsonObject config = snapshot.getAsJsonObject("pluginConfig");
        if (!snapshot.has("serviceTags") || snapshot.get("serviceTags").isJsonNull()) return null;
        if (option(config, "disable.context.enrichers") || option(config, "disable.tagpolicy.evaluation")) return null;
        JsonObject tags = snapshot.has("tagPolicies") && !snapshot.get("tagPolicies").isJsonNull() ? snapshot.getAsJsonObject("tagPolicies") : null;
        if (tags != null && (!tags.has("serviceDef") || tags.get("serviceDef").isJsonNull() ||
                !tags.has("serviceName") || tags.get("serviceName").isJsonNull() || tags.get("serviceName").getAsString().isEmpty())) return null;
        if (declaresTags(snapshot.getAsJsonObject("serviceDef")) || (tags != null && declaresTags(tags.getAsJsonObject("serviceDef")))) return null;
        return new TagParity(snapshot);
    }

    private static boolean option(JsonObject config, String suffix) {
        String key = "ranger.plugin.greenplum.policyengine.option." + suffix;
        return config != null && config.has(key) && config.get(key).getAsBoolean();
    }

    private static boolean declaresTags(JsonObject definition) {
        if (!definition.has("contextEnrichers") || definition.get("contextEnrichers").isJsonNull()) return false;
        for (var entry : definition.getAsJsonArray("contextEnrichers")) {
            if (!entry.isJsonNull() && entry.getAsJsonObject().get("enricher").getAsString().equals(RangerTagEnricher.class.getName())) return true;
        }
        return false;
    }

    static void run(GreenplumParity runner) throws Exception {
        sharedEvaluatorState(runner);
        for (String file : List.of("greenplum_tags.json", "greenplum_transforms.json",
                "greenplum_path_tags.json", "zones/greenplum_zones.json")) {
            JsonObject snapshot = runner.read(file);
            for (boolean empty : List.of(false, true)) {
                ArrayList<GreenplumParity.Query> queries = new ArrayList<>();
                for (JsonElement entry : snapshot.getAsJsonArray("tests")) {
                    JsonObject test = entry.getAsJsonObject();
                    if (empty != (test.has("emptyServiceTags") && test.get("emptyServiceTags").getAsBoolean())) continue;
                    String[] keys = {"result", "dataMaskResult", "rowFilterResult"};
                    for (int kind = 0; kind < keys.length; kind++) {
                        if (!test.has(keys[kind])) continue;
                        JsonObject request = test.getAsJsonObject("request").deepCopy();
                        request.addProperty("policyType", kind);
                        JsonObject contract = null;
                        if (file.equals("greenplum_tags.json") &&
                                test.getAsJsonArray("expectedTags").contains(new JsonPrimitive("EXPIRES_ON"))) {
                            // Policy 201 runs the JavaScript template ctx.isAccessedAfter(...).
                            // The full structural scope is denied even before expiry or on a higher resource grant.
                            contract = new JsonObject();
                            contract.addProperty("isAllowed", false);
                            contract.addProperty("isAccessDetermined", true);
                            contract.addProperty("isAudited", true);
                            contract.addProperty("policyId", 201);
                            contract.addProperty("policyVersion", 1);
                            contract.addProperty("reason", "JavaScript execution is disabled");
                        }
                        queries.add(new GreenplumParity.Query(test.get("name").getAsString() + "/" + kind,
                                request, contract, null));
                    }
                }
                if (queries.isEmpty()) continue;
                JsonObject document = snapshot.deepCopy();
                if (empty) document.remove("serviceTags");
                runner.compare("tags/" + file + (empty ? "/empty" : ""), document, queries, false);
            }
        }
    }

    private static void sharedEvaluatorState(GreenplumParity runner) throws Exception {
        var snapshot = runner.read("evaluator-state/full.json");
        snapshot.add("serviceTags",runner.read("evaluator-state/tags.json"));
        var script = runner.read("evaluator-state/checks.json");
        var cases = script.getAsJsonObject("queries");
        var checks = script.getAsJsonArray("stages").get(0).getAsJsonObject().getAsJsonArray("checks");
        var queries = new ArrayList<GreenplumParity.Query>();
        for (var entry : checks) {
            var pair = entry.getAsJsonArray();
            String name = pair.get(0).getAsString();
            var pattern = cases.getAsJsonObject(name);
            JsonObject request = new JsonObject(), resource = new JsonObject(), elements = new JsonObject();
            elements.add("database",pattern.get("database"));
            resource.add("elements",elements);
            request.add("resource",resource);
            request.add("user",pattern.get("user"));
            request.add("accessType",pattern.get("permission"));
            request.add("policyType",pattern.get("policyType"));
            queries.add(new GreenplumParity.Query(name, request, null, pair.get(1).getAsLong() != -1));
        }
        runner.compare("tags/shared-evaluator-state",snapshot,queries,false);
    }
}
