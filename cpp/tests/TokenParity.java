package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Random;

final class TokenParity {
    private static final Gson JSON = new Gson();

    static void run(GreenplumParity runner) throws Exception {
        JsonObject snapshot = runner.read("greenplum_access.json");
        JsonObject policy = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
        JsonArray values = new JsonArray();
        values.add("{key}");
        values.add("roles-{ROLES}");
        policy.getAsJsonObject("resources").getAsJsonObject("table").add("values", values);
        JsonArray policies = new JsonArray();
        policies.add(policy);
        snapshot.add("policies", policies);
        var source = GreenplumParity.fixtureQueries(snapshot).get(0).request();
        JsonObject nested = new JsonObject();
        nested.add("z", JSON.toJsonTree(List.of(1.0, "table")));
        nested.add("a", JsonNull.INSTANCE);
        List<JsonElement> inputs = new ArrayList<>(List.of(nested, JSON.toJsonTree(List.of(-0.0, true, nested)),
                new JsonPrimitive(true), new JsonPrimitive("имя"), new JsonPrimitive(123)));
        for (String value : List.of("\ud800", "\udfff", "a\ud800b", "\udfff\ud800", "\ud83d\ude00",
                "\ue000", "\ue000\ud800", "\udfff\ue000\ue000", "\\ud800", "x\u0000y")) {
            inputs.add(new JsonPrimitive(value));
            JsonObject entry = new JsonObject();
            entry.addProperty(value, value);
            inputs.add(entry);
        }
        for (double d : new double[]{0, -0.0, .001, .0001, 9999999, 1e7, 1e23,
                Math.nextDown(1e23), Math.nextUp(1e23), Double.MIN_VALUE, Double.MIN_NORMAL, Double.MAX_VALUE,
                2.240646657856283E18, 3.215528033565239E25}) inputs.add(new JsonPrimitive(d));
        Random rng = new Random(23);
        for (int i = 0; i < 2048; ++i) {
            double d = Double.longBitsToDouble(rng.nextLong());
            if (Double.isFinite(d)) inputs.add(new JsonPrimitive(d));
        }
        List<GreenplumParity.Query> cases = new ArrayList<>();
        for (var raw : inputs) {
            JsonObject request = source.deepCopy();
            JsonObject context = new JsonObject();
            context.add("token:key", raw);
            request.add("context", context);
            String table = String.valueOf(JSON.fromJson(raw, Object.class));
            request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", table);
            cases.add(new GreenplumParity.Query("token " + raw, request, null, true));
        }
        for (int count : List.of(8, 9, 10, 11, 12, 16, 24, 48, 96)) {
            JsonObject request = source.deepCopy();
            List<String> roles = new ArrayList<>();
            for (int i = 0; i < count; ++i) {
                StringBuilder name = new StringBuilder();
                for (int bit = 0; bit < 7; ++bit) name.append((i & (1 << bit)) == 0 ? "Aa" : "BB");
                roles.add(name.toString());
            }
            request.add("userRoles", JSON.toJsonTree(roles));
            HashSet<String> hashed = new HashSet<>();
            roles.forEach(hashed::add);
            var elements = request.getAsJsonObject("resource").getAsJsonObject("elements");
            elements.addProperty("table", "roles-" + hashed);
            cases.add(new GreenplumParity.Query("colliding roles " + count, request));
            JsonObject insertionOrder = request.deepCopy();
            insertionOrder.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", "roles-" + roles);
            cases.add(new GreenplumParity.Query("role insertion order " + count, insertionOrder));
            if (count >= 11) {
                var membership = new JsonArray();
                for (String name : roles) {
                    var role = new JsonObject();
                    role.addProperty("name", name);
                    role.add("users", JSON.toJsonTree(List.of(java.util.Map.of("name", source.get("user").getAsString()))));
                    membership.add(role);
                }
                var roleSnapshot = snapshot.deepCopy();
                var star = new JsonObject();
                star.add("rangerRoles", membership);
                roleSnapshot.add("roles", star);
                var resolved = source.deepCopy();
                var finalSet = new HashSet<String>();
                finalSet.addAll(hashed);
                resolved.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", "roles-" + finalSet);
                runner.compare("resource-tokens/resolved-role-collision-" + count, roleSnapshot,
                        List.of(new GreenplumParity.Query("resolved role token", resolved, null, true)), false);
            }
        }
        runner.compare("resource-tokens/native-types", snapshot, cases, false);
    }
}
