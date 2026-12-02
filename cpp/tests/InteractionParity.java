package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Replays ACCESS, DATAMASK and ROWFILTER for each original resource, right and subresource. */
final class InteractionParity {
    static void run(GreenplumParity runner) throws Exception {
        String mixed = "acceptance-interactions";
        JsonObject snapshot = runner.read(mixed + "/policies.json");
        snapshot.add("roles",runner.read("base-plugin/roles.json"));
        snapshot.add("userStore",runner.read("base-plugin/users.json"));
        snapshot.add("serviceTags",runner.read("base-plugin/tags.json"));
        compare(runner,mixed,snapshot,800);
        for (String order : List.of("abc","acb","bac","bca","cab","cba")) {
            String profile = "policy-order/" + order;
            compare(runner,profile,runner.read(profile + "/policies.json"),26);
        }
    }

    private static void compare(GreenplumParity runner, String profile, JsonObject snapshot, int count) throws Exception {
        Map<String,String> parents = new HashMap<>();
        for (var entry : snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources")) {
            var resource = entry.getAsJsonObject();
            if (resource.has("parent") && !resource.get("parent").getAsString().isBlank())
                parents.put(resource.get("name").getAsString(),resource.get("parent").getAsString());
        }
        Set<String> roleMembers = new HashSet<>();
        if (snapshot.has("roles")) {
            for (var entry : snapshot.getAsJsonObject("roles").getAsJsonArray("rangerRoles")) {
                var role = entry.getAsJsonObject();
                if (role.get("name").getAsString().equals("role-1"))
                    for (var user : role.getAsJsonArray("users"))
                        roleMembers.add(user.getAsJsonObject().get("name").getAsString());
            }
        }
        var tests = runner.read(profile + "/http.json.gz").getAsJsonArray("cases");
        if (tests.size() != count) throw new AssertionError("Unexpected size for " + profile);
        List<GreenplumParity.Query> queries = new ArrayList<>();
        List<ACLParity.Case> acls = new ArrayList<>();
        for (var entry : tests) {
            var test = entry.getAsJsonObject();
            var body = JsonParser.parseString(test.get("body").getAsString()).getAsJsonObject();
            String path = test.get("path").getAsString();
            var accesses = new JsonArray();
            if (path.endsWith("/authorize")) accesses.add(body.get("access"));
            else if (path.endsWith("/authorizeMulti")) accesses = body.getAsJsonArray("accesses");
            else if (path.endsWith("/permissions")) {
                var access = JsonParser.parseString("{\"permissions\":[\"_any\"]}").getAsJsonObject();
                access.add("resource",body.get("resource"));
                body.add("user",JsonParser.parseString("{\"name\":\"\"}"));
                body.add("access",access);
                var probe = GreenplumParity.project(body,parents);
                probe.remove("accessType");
                probe.remove("user");
                probe.remove("userGroups");
                for (var request : resources(probe,body.getAsJsonObject("resource"),parents)) {
                    var elements = request.getAsJsonObject("resource").getAsJsonObject("elements");
                    boolean restricted = !roleMembers.isEmpty() && elements.equals(CLEARANCE);
                    acls.add(new ACLParity.Case(request,restricted ? SCRIPT_ACL : null));
                }
                continue;
            } else throw new AssertionError("Unexpected corpus path " + path);
            int index = 0;
            for (var entryAccess : accesses) {
                var access = entryAccess.getAsJsonObject();
                JsonObject individual = body.deepCopy();
                individual.add("access",access);
                var base = GreenplumParity.project(individual,parents);
                if (base == null) throw new AssertionError("Incomplete resource in " + test.get("name"));
                var resources = resources(base,access.getAsJsonObject("resource"),parents);
                for (JsonObject resource : resources) for (var right : access.getAsJsonArray("permissions")) {
                    for (int kind = 0; kind < 3; kind++) {
                        var request = resource.deepCopy();
                        request.add("accessType",right);
                        request.addProperty("policyType",kind);
                        String name = test.get("name").getAsString() + "/" + index + "/" + right.getAsString() + "/" + kind;
                        queries.add(new GreenplumParity.Query(name,request,scriptRefusal(request,roleMembers),null));
                    }
                }
                index++;
            }
        }
        runner.compare("interactions/" + profile,snapshot,queries,false);
        ACLParity.compare(runner,"interactions/" + profile,snapshot,acls);
    }

    private static List<JsonObject> resources(JsonObject base, JsonObject wireResource, Map<String,String> parents) {
        List<JsonObject> out = new ArrayList<>(List.of(base));
        var children = wireResource.getAsJsonArray("subResources");
        if (children != null) for (var child : children) {
            var parts = child.getAsString().split(":",2);
            var request = base.deepCopy();
            var elements = request.getAsJsonObject("resource").getAsJsonObject("elements");
            if (!elements.has(parents.get(parts[0]))) throw new AssertionError("Unexpected relative child " + child);
            elements.addProperty(parts[0],parts[1]);
            out.add(request);
        }
        return out;
    }

    private static final JsonObject CLEARANCE = JsonParser.parseString(
            "{\"database\":\"warehouse\",\"schema\":\"checks\",\"table\":\"clearance\"}").getAsJsonObject();
    private static final JsonObject SCRIPT_ACL = JsonParser.parseString("{\"users\":{},\"groups\":{},\"roles\":{" +
            "\"role-1\":{\"select\":{\"isFinal\":true,\"result\":-1,\"policyId\":301,\"policyVersion\":2," +
            "\"reason\":\"JavaScript execution is disabled\"}}},\"dataMasks\":[],\"rowFilters\":[]}").getAsJsonObject();

    // Fixture policy 301 runs USER.clearance JS for role-1/select on warehouse.checks.clearance.
    // A matching script quarantines that policy across all three evaluation entry points.
    private static JsonObject scriptRefusal(JsonObject request, Set<String> roleMembers) {
        if (!roleMembers.contains(request.get("user").getAsString()) ||
                !request.get("accessType").getAsString().equals("select")) return null;
        var elements = request.getAsJsonObject("resource").getAsJsonObject("elements");
        if (!elements.equals(CLEARANCE)) return null;
        var contract = JsonParser.parseString("{\"isAllowed\":false,\"isAccessDetermined\":true,\"isAudited\":true," +
                "\"policyId\":301,\"policyVersion\":2,\"reason\":\"JavaScript execution is disabled\",\"zoneName\":null}").getAsJsonObject();
        if (request.get("policyType").getAsInt() != 0) contract.add("additionalInfo",JsonNull.INSTANCE);
        return contract;
    }
}
