package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Compares complete ACLs (including originating policies and obligations) with the release PDP. */
final class ACLParity {
    private static final Gson JSON = new com.google.gson.GsonBuilder().serializeNulls().create();
    record Case(JsonObject request, JsonObject contract) { }

    static void run(GreenplumParity runner) throws Exception {
        for (var entry : runner.readArray("acl/cases.json")) {
            JsonObject suite = entry.getAsJsonObject();
            String name = suite.get("snapshot").getAsString();
            JsonObject snapshot;
            if (suite.has("greenplumSnapshot")) {
                var test = runner.read("../apache/" + name).getAsJsonArray("testCases").get(0).getAsJsonObject();
                snapshot = test.getAsJsonObject("servicePolicies");
                var def = snapshot.getAsJsonObject("serviceDef");
                String component = def.get("name").getAsString();
                def.addProperty("name","greenplum");
                def.addProperty("updateTime","2025-07-19T00:00:03Z");
                var tag = JsonParser.parseString(snapshot.get("tagPolicies").toString().replace(
                        "\"" + component + ":","\"greenplum:")).getAsJsonObject();
                tag.getAsJsonObject("serviceDef").addProperty("updateTime","2025-07-19T00:00:03Z");
                snapshot.add("tagPolicies",tag);
                var assignments = runner.read("../apache/" + suite.get("tags").getAsString());
                assignments.add("serviceName",snapshot.get("serviceName"));
                snapshot.add("serviceTags",assignments);
            } else if (List.of("acl/greenplum_permissions.json", "greenplum_tags.json", "greenplum_transforms.json",
                    "zones/greenplum_zones.json").contains(name)) snapshot = runner.read(name);
            else continue;
            List<Case> tests = new ArrayList<>();
            for (var resource : suite.getAsJsonArray("resources")) {
                String path = resource.getAsString();
                JsonObject disabled = suite.getAsJsonObject("disabledJavaScript");
                JsonObject contract = disabled != null && disabled.has(path)
                        ? disabled.getAsJsonObject(path).getAsJsonObject("acls") : null;
                addKinds(tests, request(snapshot, path), contract);
            }
            compare(runner, name, snapshot, tests);
        }
        JsonObject roles = runner.read("acl/role-resolution-policies.json");
        roles.add("roles",runner.read("acl/role-resolution-checks.json").get("roles"));
        for (boolean expand : List.of(false,true)) {
            roles.add("pluginConfig", JSON.toJsonTree(Map.of(
                    "ranger.plugin.greenplum.policyengine.option.disable.role.resolution", !expand)));
            List<Case> tests = new ArrayList<>();
            for (String db : List.of("early","late","empty","classified","sales"))
                addKinds(tests, request(roles,"database:" + db),null);
            compare(runner, "acl/resolve-roles-" + expand,roles,tests);
        }
        JsonObject matchers = runner.read("greenplum_matchers.json");
        List<Case> dynamic = new ArrayList<>();
        for (var query : GreenplumParity.fixtureQueries(matchers)) {
            var input = query.request().deepCopy();
            input.addProperty("accessTime","20250201-00:00:00.000+0000");
            dynamic.add(new Case(input,null));
            var anonymous = input.deepCopy();
            anonymous.remove("user");
            dynamic.add(new Case(anonymous,null));
        }
        for (String scope : List.of("SELF","SELF_OR_DESCENDANTS")) {
            JsonObject input = request(matchers,"schema:db/public");
            input.addProperty("resourceMatchingScope",scope);
            dynamic.add(new Case(input,null));
            for (String key : List.of("database","schema","both")) {
                var partial = input.deepCopy();
                var elements = partial.getAsJsonObject("resource").getAsJsonObject("elements");
                if (!key.equals("schema")) elements.remove("database");
                if (!key.equals("database")) elements.remove("schema");
                dynamic.add(new Case(partial,null));
            }
        }
        compare(runner,"acl/matcher-and-token-scopes",matchers,dynamic);
        JsonObject blocked = runner.read("greenplum_access.json");
        blocked.add("serviceConfig", JSON.toJsonTree(Map.of("ranger.plugin.audit.filters",
                "[{'users':['alice'],'resources':{'database':{'values':['analytics']}," +
                "'schema':{'values':['public']},'table':{'values':['${{USER}}']}},'isAudited':false}]")));
        JsonObject refusal = expected(new RangerResourceACLs());
        JsonObject rights = new JsonObject();
        for (var entry : blocked.getAsJsonObject("serviceDef").getAsJsonArray("accessTypes")) {
            String right = entry.getAsJsonObject().get("name").getAsString();
            if (right.equalsIgnoreCase("all")) continue;
            var value = JSON.toJsonTree(Map.of("policyId",-1,"result",-1,"isFinal",true,
                    "reason","JavaScript execution is disabled")).getAsJsonObject();
            value.add("policyVersion",com.google.gson.JsonNull.INSTANCE);
            rights.add(right,value);
        }
        refusal.getAsJsonObject("groups").add("public",rights);
        compare(runner,"acl/service-script",blocked,List.of(
                new Case(request(blocked,"table:analytics/public/orders"),refusal),
                new Case(request(blocked,"table:archive/public/orders"),null)));
    }

    private static void addKinds(List<Case> tests, JsonObject request, JsonObject contract) {
        tests.add(new Case(request, contract));
        if (contract != null) return;
        for (int kind = 0; kind < 3; kind++) {
            var one = request.deepCopy();
            one.addProperty("policyType",kind);
            tests.add(new Case(one,null));
        }
    }

    private static JsonObject request(JsonObject snapshot, String resource) {
        var dimensions = snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources");
        String[] parts = resource.split(":",2), segments = parts[1].split("/");
        String leaf = parts[0];
        JsonObject elements = new JsonObject();
        for (int index = segments.length - 1; index >= 0; index--) {
            elements.addProperty(leaf,segments[index]);
            for (JsonElement entry : dimensions) {
                var def = entry.getAsJsonObject();
                if (!def.get("name").getAsString().equals(leaf)) continue;
                leaf = def.has("parent") ? def.get("parent").getAsString() : null;
                break;
            }
        }
        JsonObject r = new JsonObject();
        r.add("resource", JSON.toJsonTree(Map.of("elements",elements)));
        r.addProperty("accessTime","20250201-00:00:00.000+0000");
        return r;
    }

    static void compare(GreenplumParity runner, String name, JsonObject snapshot, List<Case> tests) throws Exception {
        var actual = runner.runCpp(name,snapshot,tests.stream().map(t -> JSON.toJson(t.request)).toList(),0,true);
        if (actual.size() != tests.size()) throw new AssertionError("Wrong number of ACL responses for " + name);
        var engine = runner.currentJavaEngine();
        var tags = TagParity.offlineSource(snapshot);
        int failures = 0, contracts = 0;
        for (int i = 0; i < tests.size(); i++) {
            var test = tests.get(i);
            JsonObject expected = test.contract;
            if (expected == null) {
                var request = TestPolicyEngine.gsonBuilder.fromJson(test.request, RangerAccessRequest.class);
                if (tags != null) tags.enrich(request);
                Integer type = test.request.has("policyType") ? test.request.get("policyType").getAsInt() : null;
                expected = expected(engine.getResourceACLs(request,type));
            } else contracts++;
            var cpp = JsonParser.parseString(actual.get(i));
            if (!expected.equals(cpp)) {
                if (failures < 4) System.err.printf("ACL %s / %s%n  Java/contract %s%n  C++ %s%n",name,test.request,expected,cpp);
                failures++;
            }
        }
        System.out.printf("ACL %s: %d Java comparisons, %d JS refusals, %d mismatches%n",
                name,tests.size()-contracts,contracts,failures);
        runner.addAclCounts(tests.size()-contracts,contracts);
        if (failures > 0) throw new AssertionError("ACL differences: " + name);
    }

    private static JsonObject expected(RangerResourceACLs acl) {
        JsonObject out = new JsonObject();
        out.add("users",principals(acl.getUserACLs()));
        out.add("groups",principals(acl.getGroupACLs()));
        out.add("roles",principals(acl.getRoleACLs()));
        JsonArray masks = new JsonArray(), filters = new JsonArray();
        acl.getDataMasks().forEach(m -> {
            var item = typed(m.getUsers(),m.getGroups(),m.getRoles(),m.getAccessTypes(),m.getIsConditional());
            if (m.getMaskInfo() != null) {
                JsonObject info = new JsonObject();
                info.addProperty("dataMaskType",m.getMaskInfo().getDataMaskType());
                info.addProperty("conditionExpr",m.getMaskInfo().getConditionExpr());
                info.addProperty("valueExpr",m.getMaskInfo().getValueExpr());
                item.add("maskInfo",info);
            }
            masks.add(item);
        });
        acl.getRowFilters().forEach(f -> {
            var item = typed(f.getUsers(),f.getGroups(),f.getRoles(),f.getAccessTypes(),f.getIsConditional());
            if (f.getFilterInfo() != null) {
                JsonObject info = new JsonObject();
                info.addProperty("filterExpr",f.getFilterInfo().getFilterExpr());
                item.add("filterInfo",info);
            }
            filters.add(item);
        });
        out.add("dataMasks",masks);
        out.add("rowFilters",filters);
        return out;
    }

    private static JsonObject principals(Map<String,Map<String,RangerResourceACLs.AccessResult>> entries) {
        JsonObject ret = new JsonObject();
        entries.forEach((name, rights) -> {
            JsonObject perms = new JsonObject();
            rights.forEach((right, access) -> {
                JsonObject value = new JsonObject();
                value.addProperty("result",access.getResult());
                value.addProperty("isFinal",access.getIsFinal());
                value.addProperty("policyId",access.getPolicy().getId());
                value.addProperty("policyVersion",access.getPolicy().getVersion());
                perms.add(right,value);
            });
            ret.add(name,perms);
        });
        return ret;
    }

    private static JsonObject typed(Set<String> users, Set<String> groups, Set<String> roles,
                                    Set<String> accesses,boolean conditional) {
        return JSON.toJsonTree(Map.of("users",new TreeSet<>(users),"groups",new TreeSet<>(groups),
                "roles",new TreeSet<>(roles),"accessTypes",new TreeSet<>(accesses),
                "isConditional",conditional)).getAsJsonObject();
    }
}
