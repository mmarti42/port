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
        mappedAccess(runner, "backreference");
        mappedAccess(runner, "lookbehind");
        for (String profile : List.of("lookbehind_windows/http","lookbehind_overflow/http"))
            mappedWireAccess(runner,profile);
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

    private static void mappedAccess(GreenplumParity runner, String family) throws Exception {
        var snapshot = runner.read("requestprocessor/"+family+"_access.json");
        JsonObject plugin = new JsonObject();
        plugin.addProperty("ranger.plugin.greenplum.supports.name.transformation",true);
        snapshot.add("pluginConfig",plugin);
        List<GreenplumParity.Query> cases = new ArrayList<>();
        for (var entry : snapshot.getAsJsonArray("tests")) {
            var row = entry.getAsJsonObject();
            var request = ACLParity.request(snapshot,"database:orders");
            request.add("user",row.get("principal"));
            request.addProperty("accessType","select");
            cases.add(new GreenplumParity.Query(row.get("principal").getAsString(),request,null,row.get("policyId").getAsLong() >= 0));
        }
        runner.compare("principal/regex-"+family,snapshot,cases,false);
    }

    // Both PDPs see the resource, principal and groups which the pinned HTTP fixture sent.
    // For batch requests check every individual database decision at the native engine boundary.
    static void mappedWireAccess(GreenplumParity runner, String fixture) throws Exception {
        String base = "requestprocessor/"+fixture.substring(0,fixture.lastIndexOf('/')+1);
        var wire = runner.read("requestprocessor/"+fixture+".json");
        var snapshot = runner.read(base+wire.get("snapshot").getAsString());
        var plugin = new JsonObject();
        plugin.add("ranger.plugin.greenplum.supports.name.transformation",wire.get("nameTransformation"));
        snapshot.add("pluginConfig",plugin);
        if (wire.has("rolesFile")) snapshot.add("roles",runner.read(base+wire.get("rolesFile").getAsString()));
        var queries = new ArrayList<GreenplumParity.Query>();
        for (var entry : wire.getAsJsonArray("cases")) {
            var row = entry.getAsJsonObject();
            var body = JsonParser.parseString(row.get("body").getAsString()).getAsJsonObject();
            var response = row.getAsJsonObject("expected").getAsJsonObject("json");
            boolean multi = body.has("accesses");
            int count = multi ? body.getAsJsonArray("accesses").size() : 1;
            for (int i = 0; i < count; i++) {
                var part = body.deepCopy();
                if (multi) part.add("access",body.getAsJsonArray("accesses").get(i));
                var expected = multi ? response.getAsJsonArray("accesses").get(i).getAsJsonObject() : response;
                var request = GreenplumParity.project(part,Map.of());
                if (request == null) throw new AssertionError("incomplete database in "+part);
                for (var permission : part.getAsJsonObject("access").getAsJsonArray("permissions")) {
                    var decision = expected.getAsJsonObject("permissions").getAsJsonObject(permission.getAsString()).getAsJsonObject("access");
                    boolean allow = decision.get("decision").getAsString().equals("ALLOW");
                    var individual = request.deepCopy();
                    individual.add("accessType",permission);
                    queries.add(new GreenplumParity.Query(body.get("requestId").getAsString()+"/"+i+"/"+permission.getAsString(),individual,null,allow));
                }
            }
        }
        runner.compare("principal/wire-"+fixture,snapshot,queries,false);
    }
}
