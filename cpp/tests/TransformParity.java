package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import org.apache.ranger.plugin.policyengine.GreenplumParity.Query;

final class TransformParity {
    static void run(GreenplumParity runner) throws Exception {
        JsonObject snapshot = runner.read("greenplum_transforms.json");
        snapshot.remove("tagPolicies");
        snapshot.remove("serviceTags");
        ArrayList<Query> inputs = new ArrayList<>();
        for (JsonElement entry : snapshot.getAsJsonArray("tests")) {
            JsonObject test = entry.getAsJsonObject();
            for (int type = 0; type <= 2; type++)
                inputs.add(typed(test.get("name").getAsString(), test.getAsJsonObject("request"), type));
        }
        runner.compare("resource-obligations", snapshot, inputs, false);

        JsonObject order = runner.read("greenplum_evaluator_order.json");
        inputs.clear();
        for (JsonElement entry : order.getAsJsonArray("tests"))
            for (int type = 0; type <= 2; type++)
                inputs.add(typed("policy order", entry.getAsJsonObject().getAsJsonObject("request"), type));
        runner.compare("typed-policy-order", order, inputs, false);

        JsonObject lifecycle = runner.read("embedded/typed-lifecycle.json");
        JsonObject typedSnapshot = runner.read("embedded/" + lifecycle.get("policies").getAsString());
        inputs.clear();
        for (JsonElement user : lifecycle.getAsJsonArray("users")) {
            for (String access : List.of("select", "write", "_any")) {
                JsonObject request = new JsonObject();
                request.add("user", user);
                request.addProperty("accessType", access);
                JsonObject resource = new JsonObject();
                resource.add("elements", lifecycle.get("resource"));
                request.add("resource", resource);
                for (int type = 0; type <= 2; type++)
                    inputs.add(typed(user.getAsString() + "/" + access, request, type));
            }
        }
        runner.compare("typed-missing-null-empty-and-any", typedSnapshot, inputs, false);
        typedTrees(runner);
        partialTypedDefinition(runner);
        scriptGate(runner, snapshot);
    }

    private static void partialTypedDefinition(GreenplumParity runner) throws Exception {
        JsonObject source = runner.read("evaluator-state/partial-typed.json");
        var rows = runner.read("evaluator-state/typed-definition-checks.json")
                .getAsJsonObject("partial").getAsJsonArray("queries");
        List<Query> requests = new ArrayList<>();
        List<ACLParity.Case> acls = new ArrayList<>();
        for (var entry : rows) {
            var row = entry.getAsJsonArray();
            String path = row.get(0).getAsString();
            var request = ACLParity.request(source, path);
            request.add("user", row.get(1));
            request.addProperty("accessType", "select");
            acls.add(new ACLParity.Case(request, null));
            for (int kind = 0; kind <= 2; kind++)
                requests.add(typed(path + "/" + row.get(1).getAsString(), request, kind));
        }
        for (String variant : List.of("as-written", "empty-mask-resources", "disabled-policies")) {
            var snapshot = source.deepCopy();
            if (variant.equals("empty-mask-resources")) {
                snapshot.getAsJsonObject("serviceDef").getAsJsonObject("dataMaskDef")
                        .add("resources", new com.google.gson.JsonArray());
            } else if (variant.equals("disabled-policies")) {
                for (var entry : snapshot.getAsJsonArray("policies")) {
                    var policy = entry.getAsJsonObject();
                    int id = policy.get("id").getAsInt();
                    if (id == 300 || id == 310 || id == 320) policy.addProperty("isEnabled", false);
                }
            }
            String suite = "partial-typed-definition/" + variant;
            runner.compare(suite, snapshot, requests, false);
            ACLParity.compare(runner, suite, snapshot, acls);
        }
    }

    private static void typedTrees(GreenplumParity runner) throws Exception {
        JsonObject corpus = runner.read("embedded/valid-typed-trees.json");
        for (JsonElement version : corpus.getAsJsonArray("versions")) {
            JsonObject snapshot = version.getAsJsonObject();
            var parents = new HashMap<String, String>();
            for (JsonElement raw : snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources")) {
                var resource = raw.getAsJsonObject();
                parents.put(resource.get("name").getAsString(),
                        resource.has("parent") ? resource.get("parent").getAsString() : null);
            }
            ArrayList<Query> inputs = new ArrayList<>();
            for (JsonElement raw : corpus.getAsJsonArray("queries")) {
                var name = raw.getAsJsonObject().get("rrn").getAsString().split(":", 2);
                var values = name[1].split("/");
                String key = name[0];
                JsonObject elements = new JsonObject();
                int idx = values.length;
                while (idx > 0 && key != null && parents.containsKey(key)) {
                    elements.addProperty(key, values[--idx]);
                    key = parents.get(key);
                }
                // This gate exercises complete snapshots and already-decoded native requests.
                // An RRN missing from this version has no native resource in that serviceDef.
                if (idx != 0 || key != null) continue;
                JsonObject resource = new JsonObject();
                resource.add("elements", elements);
                JsonObject request = new JsonObject();
                request.addProperty("user", "reader");
                request.addProperty("accessType", "select");
                request.add("resource", resource);
                for (int type = 0; type <= 2; type++)
                    inputs.add(typed(raw.getAsJsonObject().get("name").getAsString(), request, type));
            }
            runner.compare("complete-typed-tree/" + snapshot.get("policyVersion"), snapshot, inputs, false);
        }
    }

    static Query typed(String name, JsonObject source, int kind) {
        JsonObject request = source.deepCopy();
        request.addProperty("policyType", kind);
        return new Query(name + "/" + kind, request);
    }

    private static void scriptGate(GreenplumParity runner, JsonObject snapshot) throws Exception {
        for (int scriptedKind = 1; scriptedKind <= 2; scriptedKind++) {
            JsonObject data = snapshot.deepCopy();
            JsonObject policy = data.getAsJsonArray("policies").get(scriptedKind - 1).getAsJsonObject();
            String itemKey = scriptedKind == 1 ? "dataMaskPolicyItems" : "rowFilterPolicyItems";
            JsonObject item = policy.getAsJsonArray(itemKey).get(0).getAsJsonObject();
            if (scriptedKind == 1) item.getAsJsonObject("dataMaskInfo").addProperty("valueExpr", "${{true}}");
            else item.getAsJsonObject("rowFilterInfo").addProperty("filterExpr", "x in [[${{USER}}]]");
            JsonObject source = data.getAsJsonArray("tests").get(0).getAsJsonObject().getAsJsonObject("request").deepCopy();
            if (scriptedKind == 2) source.getAsJsonObject("resource").getAsJsonObject("elements").remove("column");
            ArrayList<Query> inputs = new ArrayList<>();
            for (int type = 0; type <= 2; type++) {
                Query base = typed("typed script barrier", source, type);
                JsonObject expected = new JsonObject();
                expected.addProperty("isAllowed", false);
                expected.addProperty("isAccessDetermined", true);
                expected.addProperty("isAudited", true);
                expected.add("policyId", policy.get("id"));
                expected.add("policyVersion", policy.get("version"));
                expected.addProperty("reason", "JavaScript execution is disabled");
                if (type != 0) expected.add("additionalInfo", JsonNull.INSTANCE);
                inputs.add(new Query(base.name(), base.request(), expected, null));
                JsonObject other = source.deepCopy();
                other.addProperty("user", "fixture_other");
                inputs.add(typed("outside script scope", other, type));
            }
            runner.compare("typed-script-scope/" + scriptedKind, data, inputs, false);
        }
    }
}
