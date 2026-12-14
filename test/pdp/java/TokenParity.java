package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Random;

final class TokenParity {
    private static final Gson JSON = new Gson();

    static void run(GreenplumParity runner) throws Exception {
        reservedTokens(runner);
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
        inputs.add(JsonParser.parseString("-0"));
        inputs.add(JsonParser.parseString("[0,-0,-0.0,-0E0]"));
        inputs.add(JsonParser.parseString("{\"z\":[\"1.0\",\"table\"],\"a\":null}"));
        inputs.add(JSON.toJsonTree(List.of("123", true, "001")));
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
        // JDK 17's shortest spelling changes at binary and decimal boundaries,
        // even for adjacent subnormal values. A resource token compares that spelling.
        var boundaries = new java.util.LinkedHashSet<Double>();
        for (int exponent = -1074; exponent <= 1023; ++exponent) {
            double value = Math.scalb(1.0, exponent);
            boundaries.add(Math.nextDown(value));
            boundaries.add(value);
            boundaries.add(Math.nextUp(value));
        }
        for (int exponent = -323; exponent <= 308; ++exponent) {
            double value = Double.parseDouble("1e" + exponent);
            boundaries.add(Math.nextDown(value));
            boundaries.add(value);
            boundaries.add(Math.nextUp(value));
        }
        for (long bits = 1; bits <= 256; ++bits) boundaries.add(Double.longBitsToDouble(bits));
        boundaries.forEach(value -> inputs.add(new JsonPrimitive(value)));
        List<GreenplumParity.Query> cases = new ArrayList<>();
        List<String> numeric = new ArrayList<>();
        for (var raw : inputs) {
            JsonObject request = source.deepCopy();
            JsonObject context = new JsonObject();
            context.add("token:key", raw);
            request.add("context", context);
            String table = String.valueOf(JSON.fromJson(raw, Object.class));
            request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", table);
            if (containsNumber(raw)) {
                // Use Java's spelling as the resource name, but require a refusal
                // instead of treating this unsupported input as a parity success.
                numeric.add(JSON.toJson(request));
            } else {
                cases.add(new GreenplumParity.Query("token " + raw, request, null, true));
            }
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
        var replies = runner.runCpp("resource-tokens/numeric", snapshot.deepCopy(), numeric, 0, false);
        if (numeric.isEmpty() || replies.size() != numeric.size()) throw new AssertionError("Missing numeric token results");
        for (int i = 0; i < replies.size(); i++) {
            var decision = JsonParser.parseString(replies.get(i)).getAsJsonObject();
            if (decision.get("isAllowed").getAsBoolean() || !decision.get("isAccessDetermined").getAsBoolean()
                    || decision.get("policyId").getAsLong() != -1
                    || !"Numeric resource tokens are not supported".equals(decision.get("reason").getAsString())) {
                throw new AssertionError(numeric.get(i) + " -> " + decision);
            }
        }
        System.out.printf("resource-tokens/numeric: %d explicit refusals%n", numeric.size());
    }

    private static boolean containsNumber(JsonElement value) {
        if (value.isJsonPrimitive()) return value.getAsJsonPrimitive().isNumber();
        if (value.isJsonArray()) {
            for (var entry : value.getAsJsonArray()) if (containsNumber(entry)) return true;
        } else if (value.isJsonObject()) {
            for (var entry : value.getAsJsonObject().entrySet()) if (containsNumber(entry.getValue())) return true;
        }
        return false;
    }

    private static void reservedTokens(GreenplumParity runner) throws Exception {
        for (String token : List.of("USER", "OWNER", "ROLES")) {
            var snapshot = runner.read("greenplum_access.json");
            var policy = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
            var selector = "x-{" + token + "}";
            policy.getAsJsonObject("resources").getAsJsonObject("table").add("values", JSON.toJsonTree(List.of(selector)));
            var item = policy.getAsJsonArray("policyItems").get(0).getAsJsonObject();
            item.remove("users");
            item.add("groups", JSON.toJsonTree(List.of("public")));
            var policies = new JsonArray();
            policies.add(policy);
            snapshot.add("policies", policies);
            var source = GreenplumParity.fixtureQueries(snapshot).get(0).request();
            var queries = new ArrayList<GreenplumParity.Query>();
            var badTypes = new ArrayList<JsonObject>();
            for (String stored : List.of("missing", "null", "empty", "member")) {
                for (String supplied : List.of("missing", "null", "empty", "wire")) {
                    var input = source.deepCopy();
                    var target = token.equals("OWNER") ? input.getAsJsonObject("resource") : input;
                    String field = token.equals("OWNER") ? "ownerUser" : token.equals("ROLES") ? "userRoles" : "user";
                    target.remove(field);
                    if (stored.equals("null")) target.add(field, JsonNull.INSTANCE);
                    if (stored.equals("empty")) target.add(field, token.equals("ROLES") ? new JsonArray() : new JsonPrimitive(""));
                    if (stored.equals("member")) target.add(field, token.equals("ROLES") ?
                            JSON.toJsonTree(List.of("member")) : new JsonPrimitive("member"));
                    var ctx = new JsonObject();
                    if (supplied.equals("null")) ctx.add("token:" + token, JsonNull.INSTANCE);
                    if (supplied.equals("empty") || supplied.equals("wire"))
                        ctx.addProperty("token:" + token, supplied.equals("empty") ? "" : "wire");
                    input.add("context", ctx);
                    if (token.equals("ROLES") && !stored.equals("member") && !supplied.equals("missing")
                            && !supplied.equals("null")) {
                        badTypes.add(input);
                        continue;
                    }
                    for (String table : List.of(selector, "x-", "x-wire", "x-member", "x-[]", "x-[member]")) {
                        var request = input.deepCopy();
                        request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", table);
                        queries.add(new GreenplumParity.Query(stored + "/" + supplied + "/" + table, request));
                    }
                }
            }
            runner.compare("resource-tokens/reserved-" + token, snapshot, queries, false);
            if (!badTypes.isEmpty()) {
                for (JsonElement value : List.of(new JsonArray(), JSON.toJsonTree(List.of("member")),
                        new JsonObject(), new JsonPrimitive(true), new JsonPrimitive(0))) {
                    var request = source.deepCopy();
                    request.remove("userRoles");
                    var context = new JsonObject();
                    context.add("token:ROLES", value);
                    request.add("context", context);
                    badTypes.add(request);
                }
                var replies = runner.runCpp("resource-tokens/role-context-type", snapshot,
                        badTypes.stream().map(JSON::toJson).toList(), 1, false);
                var java = runner.currentJavaEngine();
                for (int i = 0; i < badTypes.size(); ++i) {
                    try {
                        GreenplumParity.javaDecision(java, null, badTypes.get(i));
                        throw new AssertionError("Java accepted the untyped role context " + badTypes.get(i));
                    } catch (ClassCastException expected) {
                        if (!replies.get(i).contains("token:ROLES")) throw new AssertionError(replies.get(i));
                    }
                }
                System.out.printf("resource-tokens/role-context-type: %d matching input errors%n", badTypes.size());
            }
        }
    }
}
