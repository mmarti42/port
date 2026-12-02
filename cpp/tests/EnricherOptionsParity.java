package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;

/** Covers class activation independently from possession of the materialized document. */
final class EnricherOptionsParity {
    private static final Gson JSON = new Gson();
    static void run(GreenplumParity runner) throws Exception {
        JsonObject corpus = runner.read("greenplum_tags.json");
        var tagPolicies = corpus.getAsJsonObject("tagPolicies").getAsJsonArray("policies");
        for (int i = tagPolicies.size() - 1; i >= 0; --i)
            if (tagPolicies.get(i).getAsJsonObject().get("id").getAsInt() == 201) tagPolicies.remove(i);
        var queries = new ArrayList<GreenplumParity.Query>();
        for (var entry : corpus.getAsJsonArray("tests")) {
            var test = entry.getAsJsonObject();
            if (test.has("emptyServiceTags") && test.get("emptyServiceTags").getAsBoolean()) continue;
            queries.add(new GreenplumParity.Query(test.get("name").getAsString(), test.getAsJsonObject("request").deepCopy()));
        }
        for (String location : List.of("ready", "service", "tags")) {
            for (String mode : List.of("active", "class-disabled", "enrichers-disabled", "tag-evaluation-disabled", "empty-tag-service-name")) {
                var input = corpus.deepCopy();
                if (!location.equals("ready")) {
                    var def = location.equals("service") ? input.getAsJsonObject("serviceDef") :
                            input.getAsJsonObject("tagPolicies").getAsJsonObject("serviceDef");
                    JsonArray list = new JsonArray();
                    list.add(JSON.toJsonTree(Map.of("itemId", 1, "name", "tags", "enricher", RangerTagEnricher.class.getName(),
                            "enricherOptions", Map.of("IsEnabled", !mode.equals("class-disabled")))));
                    def.add("contextEnrichers", list);
                }
                if (mode.equals("enrichers-disabled") || mode.equals("tag-evaluation-disabled")) {
                    var suffix = mode.equals("enrichers-disabled") ? "disable.context.enrichers" : "disable.tagpolicy.evaluation";
                    input.add("pluginConfig", JSON.toJsonTree(Map.of("ranger.plugin.greenplum.policyengine.option." + suffix, true)));
                }
                if (mode.equals("empty-tag-service-name")) input.getAsJsonObject("tagPolicies").addProperty("serviceName", "");
                runner.compare("tag-options/" + location + "/" + mode, input, queries, false);
            }
        }
    }
}
