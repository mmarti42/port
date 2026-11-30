package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import com.google.gson.Gson;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import org.apache.ranger.plugin.model.RangerRole;
import org.apache.ranger.plugin.util.*;

public final class RoleDecoderOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SHARED = "_emailAddress.shared@lab.test";

    @org.junit.Test public void sourceReaders() throws Exception {
        try (var in = new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/userstore/role-readers.json.gz")))) {
            org.junit.Assert.assertEquals(JSON.readTree(in), observations());
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("metadata")) {
            var rows = metadata();
            JSON.writeValue(Path.of(args[1]).toFile(), rows);
            System.out.println("ROLE_METADATA_PROFILES " + rows.size());
            return;
        }
        var results = observations();
        try (var stream = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0])))) {
            JSON.writeValue(stream, results);
        }
        System.out.println("ROLE_DECODER_PROFILES " + results.size());
    }

    @org.junit.Test public void roleMetadata() throws Exception {
        org.junit.Assert.assertEquals(JSON.readTree(Path.of("/fixtures/userstore/role-metadata.json").toFile()), metadata());
    }

    private static ArrayNode metadata() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var oracle = new MultiSourceUserStoreOracle();
        var rows = JSON.createArrayNode();
        var variants = new LinkedHashMap<String,String>();
        for (String number : List.of("0","-0","-0.0","2147483647","2147483648","-2147483649",
                "9223372036854775807","-9223372036854775808","9223372036854775808","-9223372036854775809",
                "18446744073709551616","-18446744073709551616","340282366920938463463374607431768211457",
                "1e-320","-3.125e43","1.7976931348623157e308","1e309","-1e309","1e-400","-1e-400")) {
            variants.put(number, "\"options\":{\"value\":" + number + "}");
        }
        for (String unit : List.of("d800","dfff","fffd","fdd0","d83d\\udc18")) {
            String s = "\\u" + unit;
            variants.put("description-" + unit, "\"description\":\"dept-" + s + "\"");
            variants.put("option-key-" + unit, "\"options\":{\"" + s + "\":1,\"other\":0}");
            variants.put("nested-value-" + unit, "\"options\":{\"list\":[true,null,{\"v\":\"" + s + "\"}]}");
        }
        variants.put("two-distinct-option-keys", "\"options\":{\"\\ud800\":11,\"\\ufffd\":12}");
        variants.put("two-distinct-nested-keys", "\"options\":{\"v\":{\"\\udfff\":7,\"\\ufffd\":8}}");
        variants.put("marker-sequence", "\"options\":{\"\\ufdd0\\ue000\":\"\\ufdd0\\ufdd0\",\"\\ud800\":\"\\udfff\"}");
        variants.put("nested-wide-integer", "\"options\":{\"v\":[[-18446744073709551617,{\"record\":9223372036854775808}]]}");
        for (var v : variants.entrySet()) {
            String raw = "{\"roleVersion\":4,\"rangerRoles\":[{\"name\":\"members5\",\"users\":[{\"name\":\"BB\"}]," + v.getValue()
                + "},{\"name\":\"" + SHARED + "\",\"users\":[{\"name\":\"Aa\"}],\"roles\":[{\"name\":\"members5\"}]}]}";
            var row = rows.addObject().put("name", v.getKey()).put("raw", raw);
            for (String reader : List.of("embedded","admin")) {
                oracle.roles = reader.equals("embedded") ? new Gson().fromJson(raw, RangerRoles.class)
                        : JsonUtilsV2.jsonToObj(raw, RangerRoles.class);
                var child = oracle.roles.getRangerRoles().stream().filter(r -> r.getName().equals("members5")).findFirst().orElseThrow();
                var store = oracle.source("retriever_1_role", "attrName=_emailAddress").retrieveUserStoreInfo(-1, 0);
                var observation = row.putObject(reader).put("hash", child.hashCode())
                        .put("owner", new RangerUserStoreUtil(store).getUserNameFromEmail("shared@lab.test"));
                store.dedupStrings();
                observation.put("dedupOwner", new RangerUserStoreUtil(store).getUserNameFromEmail("shared@lab.test"));
            }
        }
        return rows;
    }

    private static ObjectNode role(String name, String... users) {
        var role = JSON.createObjectNode().put("name", name);
        if (users.length != 0) {
            var members = role.putArray("users");
            for (String user : users) members.addObject().put("name", user);
        }
        return role;
    }

    private static ArrayNode observations() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var oracle = new MultiSourceUserStoreOracle();
        var rows = JSON.createArrayNode();
        for (int i = 0; i < 24; i++) {
            for (boolean reverse : List.of(false, true)) {
                var row = rows.addObject().put("name", i + "/" + reverse);
                var doc = row.putObject("roles").put("roleVersion", 4);
                var ordered = new ArrayList<ObjectNode>();
                var child = role("members" + i, "BB");
                var parent = role(SHARED, "Aa");
                parent.putArray("roles").addObject().put("name", child.get("name").asText());
                ordered.add(child);
                ordered.add(parent);
                if (i >= 8) {
                    var extra = role("staff" + i, "shared", "other");
                    child.putArray("roles").addObject().put("name", extra.path("name").asText());
                    if ((i & 1) == 0) extra.putArray("roles").addObject().put("name", parent.path("name").asText());
                    ordered.add(extra);
                    child.putArray("groups").addObject().put("name", "engineers").put("isAdmin", true);
                    child.put("description", "data 🐘 " + i);
                    var options = child.putObject("options");
                    options.putArray("records").add("analyst").add(true).addNull().addObject().put("weight", i);
                    options.put("fraction", (i + 1) * 0.125);
                    options.put("large", 9_007_199_254_740_991L);
                }
                if (i >= 16) {
                    ordered.add(role("scope.Aa","BB","Aa","other"));
                    ordered.add(role("scope.BB","Aa","BB","other"));
                    for (int j = 0; j < i - 6; j++) ordered.add(role("member-set-" + j, "user-" + j));
                }
                if (reverse) Collections.reverse(ordered);
                var roles = doc.putArray("rangerRoles");
                for (var r : ordered) roles.add(r);
                for (String reader : List.of("embedded", "admin")) {
                    String raw = doc.toString();
                    oracle.roles = reader.equals("embedded") ? new Gson().fromJson(raw, RangerRoles.class)
                            : JsonUtilsV2.jsonToObj(raw, RangerRoles.class);
                    var result = row.putObject(reader);
                    var roleHashes = result.putObject("hashes");
                    for (RangerRole r : oracle.roles.getRangerRoles()) roleHashes.put(r.getName(), r.hashCode());
                    var mapping = new RangerRolesUtil(oracle.roles).getUserRoleMapping();
                    result.set("users", JSON.valueToTree(mapping.keySet()));
                    result.set("memberships", JSON.valueToTree(mapping));
                    var store = oracle.source("retriever_1_role", "attrName=_emailAddress",
                            "retriever_2_role", "attrName=scope").retrieveUserStoreInfo(-1, 0);
                    result.set("attrs", JSON.valueToTree(store.getUserAttrMapping()));
                    result.put("owner", new RangerUserStoreUtil(store).getUserNameFromEmail("shared@lab.test"));
                }
            }
        }
        return rows;
    }
}
