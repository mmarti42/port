package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.gson.Gson;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import org.apache.ranger.authorization.utils.JsonUtils;
import org.apache.ranger.plugin.util.JsonUtilsV2;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.RangerRolesUtil;
import org.apache.ranger.plugin.util.RangerUserStore;

public final class RoleOrderOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String EMAIL_ROLE = "_emailAddress.shared@lab.test";

    @org.junit.Test public void sourceAndCacheOrder() throws Exception {
        try (var input = new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/userstore/role-member-order.json.gz")))) {
            org.junit.Assert.assertEquals(JSON.readTree(input), observations());
        }
    }

    public static void main(String[] args) throws Exception {
        var rows = observations();
        try (var out = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0])))) {
            JSON.writeValue(out, rows);
        }
        System.out.println("ROLE_ORDER_PROFILES " + rows.size());
    }

    private static ArrayNode observations() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        var oracle = new MultiSourceUserStoreOracle();
        var rows = JSON.createArrayNode();
        var gson = new Gson();
        for (String family : List.of("equal", "bucket", "mixed")) {
            var names = new ArrayList<String>();
            for (int i = 0; names.size() < 40; i++) {
                String name = "user-" + i;
                if (family.equals("equal")) {
                    var text = new StringBuilder();
                    for (int bit = 0; bit < 6; bit++) text.append((i & (1 << bit)) == 0 ? "Aa" : "BB");
                    name = text.toString();
                } else if (family.equals("bucket")) {
                    int hash = name.hashCode();
                    if (((hash ^ (hash >>> 16)) & 15) != 1) continue;
                } else if ((i % 3) == 0) {
                    name += "-🟢";
                }
                names.add(name);
            }
            for (int size : new int[]{1,2,7,8,9,10,12,13,14,23,24,25,32,40}) {
                for (boolean reverse : List.of(false, true)) {
                    var members = new ArrayList<>(names.subList(0, size));
                    if (reverse) Collections.reverse(members);
                    members.add(1, members.get(0));
                    members.add("");
                    var row = rows.addObject().put("name", family + "/" + size + "/" + reverse);
                    var roleDoc = row.putObject("roles").put("roleVersion", 4);
                    var roles = roleDoc.putArray("rangerRoles");
                    var role = roles.addObject().put("name", EMAIL_ROLE);
                    var users = role.putArray("users");
                    for (String user : members) users.addObject().put("name", user);
                    if (reverse) {
                        roles.addObject().put("name", "unrelated-parent").putArray("roles")
                             .addObject().put("name", EMAIL_ROLE);
                    }
                    measureBothReaders(oracle, gson, row, roleDoc);
                }
            }
        }
        for (int size : new int[]{2,12,13,24,25,48,49,96}) {
            int capacity = 16;
            while (size > capacity * 3 / 4) capacity *= 2;
            Set<Integer> buckets = new HashSet<>();
            List<String> names = new ArrayList<>();
            for (int i = 0; names.size() < size; i++) {
                String name = "account-" + i;
                int hash = name.hashCode();
                if (buckets.add((hash ^ (hash >>> 16)) & (capacity - 1))) names.add(name);
            }
            for (boolean reverse : List.of(false, true)) {
                if (reverse) Collections.reverse(names);
                var row = rows.addObject().put("name", "independent/" + size + "/" + reverse);
                var roleDoc = row.putObject("roles").put("roleVersion", 4);
                var roles = roleDoc.putArray("rangerRoles");
                var children = roles.addObject().put("name", EMAIL_ROLE).putArray("roles");
                for (int i = 0; i < 2; i++) {
                    String child = "group-role-" + i;
                    children.addObject().put("name", child);
                    var members = roles.addObject().put("name", child).putArray("users");
                    for (int j = i; j < names.size(); j += 2) members.addObject().put("name", names.get(j));
                }
                measureBothReaders(oracle, gson, row, roleDoc);
            }
        }
        return rows;
    }

    private static void measureBothReaders(MultiSourceUserStoreOracle oracle, Gson gson, ObjectNode row, ObjectNode doc) throws Exception {
        String input = doc.toString();
        var expected = measure(oracle, gson.fromJson(input, RangerRoles.class));
        var admin = measure(oracle, JsonUtilsV2.jsonToObj(input, RangerRoles.class));
        org.junit.Assert.assertEquals(row.get("name").asText(), expected, admin);
        row.setAll(expected);
    }

    private static ObjectNode measure(MultiSourceUserStoreOracle oracle, RangerRoles roles) throws Exception {
        oracle.roles = roles;
        var result = JSON.createObjectNode();
        var roleMap = new RangerRolesUtil(roles).getUserRoleMapping();
        result.set("memberMap", JSON.valueToTree(roleMap.keySet()));
        for (boolean dedup : List.of(false, true)) {
            var source = oracle.source("retriever_1_role", "attrName=_emailAddress");
            var store = source.retrieveUserStoreInfo(-1, 0);
            if (dedup) store.dedupStrings();
            result.set("live" + dedup, FileOrderOracle.observation(store));
            var buffer = new StringWriter();
            JsonUtils.objectToWriter(buffer, store);
            var cache = JsonUtils.jsonToObject(new StringReader(buffer.toString()), RangerUserStore.class);
            if (dedup) cache.dedupStrings();
            result.set("cache" + dedup, FileOrderOracle.observation(cache));
        }
        return result;
    }
}
