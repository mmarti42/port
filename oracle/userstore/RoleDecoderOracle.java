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
        var results = observations();
        try (var stream = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0])))) {
            JSON.writeValue(stream, results);
        }
        System.out.println("ROLE_DECODER_PROFILES " + results.size());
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
