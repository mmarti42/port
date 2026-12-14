package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class AuditParity {
    private static final Gson JSON = new Gson();
    private static final String FILTERS = "ranger.plugin.audit.filters";

    static void run(GreenplumParity runner) throws Exception {
        JsonObject snapshot = runner.read("greenplum_access.json");
        JsonObject sample = GreenplumParity.fixtureQueries(snapshot).get(0).request();
        resultMetadata(runner,snapshot,sample);
        List<GreenplumParity.Query> queries = new ArrayList<>();
        for (String user : List.of("alice", "bob", "nobody", "rootUser", "owner")) {
            for (String group : List.of("admins", "silent", "unlisted")) {
                for (String right : List.of("select", "insert", "unknown", "_super_user")) {
                    JsonObject request = sample.deepCopy();
                    request.addProperty("user", user);
                    request.add("userGroups", JSON.toJsonTree(List.of(group)));
                    request.add("userRoles", JSON.toJsonTree(group.equals("silent") ? List.of("audit-role") : List.of()));
                    request.getAsJsonObject("resource").addProperty("ownerUser", "owner");
                    if (user.equals("nobody")) request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("database", "archive");
                    request.addProperty("accessType", right);
                    request.addProperty("action", group.equals("silent") ? "DDL" : "read");
                    queries.add(new GreenplumParity.Query("audit " + user + "/" + group + "/" + right, request));
                }
            }
        }
        var profiles = new LinkedHashMap<String, Map<String, String>>();
        profiles.put("principals", Map.of("ranger.plugin.super.users", " unused, rootUser ",
                "ranger.plugin.super.groups", "admins", "ranger.plugin.audit.exclude.users", "alice, unknown",
                "ranger.plugin.audit.exclude.roles", "audit-role", "ranger.plugin.audit.exclude.groups", "admins"));
        profiles.put("permit-and-deny", Map.of(FILTERS, "[{'accessResult':'DENIED','isAudited':false},{'accessResult':'ALLOWED','isAudited':true}]"));
        profiles.put("identity-order", Map.of(FILTERS, "[{'users':['{OWNER}'],'isAudited':false},{'roles':['audit-role'],'isAudited':false}," +
                "{'groups':['admins'],'isAudited':true},{'users':['{USER}'],'isAudited':false},{'isAudited':true}]"));
        profiles.put("actions-access-types", Map.of(FILTERS, "[{'users':['alice'],'groups':['silent'],'actions':['DDL'],'accessTypes':['select'],'isAudited':false}]"));
        profiles.put("resources", Map.of(FILTERS, "[{'resources':{'database':{'values':['analytics']},'schema':{'values':['public']}," +
                "'table':{'values':['order*']}},'accessResult':'DENIED','isAudited':false},{'isAudited':true}]"));
        profiles.put("excluded-but-explicit", Map.of("ranger.plugin.audit.exclude.users", "alice", FILTERS, "[{'users':['alice'],'isAudited':true}]"));
        profiles.put("nonmatching", Map.of(FILTERS, "[{'users':['unseen'],'isAudited':true}]"));
        profiles.put("missing-value", Map.of(FILTERS, "[{'users':['alice']},{'users':['alice'],'isAudited':false}]"));
        for (var profile : profiles.entrySet()) {
            JsonObject configured = snapshot.deepCopy();
            configured.add("serviceConfig", JSON.toJsonTree(profile.getValue()));
            runner.compare("service-audit/" + profile.getKey(), configured, queries, false);
        }
        JsonObject both = snapshot.deepCopy();
        both.add("serviceConfig", JSON.toJsonTree(Map.of("ranger.plugin.super.users", "owner",
                "ranger.plugin.audit.exclude.groups", "silent")));
        both.add("pluginConfig", JSON.toJsonTree(Map.of("ranger.plugin.greenplum.super.groups", "admins",
                "ranger.plugin.greenplum.super.users", "rootUser", "ranger.plugin.greenplum.audit.exclude.users", "alice",
                "ranger.plugin.greenplum.audit.exclude.roles", "audit-role")));
        runner.compare("service-audit/plugin-and-service-config", both, queries, false);
        JsonObject empty = snapshot.deepCopy();
        empty.add("policies", new JsonArray());
        empty.add("serviceConfig", JSON.toJsonTree(Map.of("ranger.plugin.super.users", "rootUser", FILTERS,
                "[{'accessResult':'NOT_DETERMINED','isAudited':false}]")));
        runner.compare("service-audit/undetermined", empty, queries, false);

        JsonObject tagged = runner.read("greenplum_tags.json");
        JsonArray policyRows = tagged.getAsJsonObject("tagPolicies").getAsJsonArray("policies");
        // Isolate filter precedence; authorization for these probes comes from the resource policies.
        while (policyRows.size() > 0) policyRows.remove(0);
        tagged.add("serviceConfig", JSON.toJsonTree(Map.of(FILTERS, "[{'isAudited':false}]")));
        tagged.getAsJsonObject("tagPolicies").add("serviceConfig", JSON.toJsonTree(Map.of(FILTERS,
                "[{'resources':{'tag':{'values':['PUBLISHED']}},'isAudited':true},{'isAudited':false}]")));
        runner.compare("service-audit/tag-before-resource", tagged, GreenplumParity.fixtureQueries(tagged), false);

        JsonObject unsafe = snapshot.deepCopy();
        unsafe.add("serviceConfig", JSON.toJsonTree(Map.of(FILTERS,
                "[{'resources':{'database':{'values':['analytics']},'schema':{'values':['public']}," +
                "'table':{'values':['${{USER}}']}},'users':['alice'],'isAudited':false}]")));
        JsonObject expected = JSON.toJsonTree(Map.of("isAllowed", false, "isAccessDetermined", true, "isAudited", true,
                "policyId", -1, "reason", "JavaScript execution is disabled")).getAsJsonObject();
        expected.add("policyVersion", com.google.gson.JsonNull.INSTANCE);
        runner.compare("service-audit/javascript", unsafe, List.of(
                new GreenplumParity.Query("applicable audit selector", sample, expected, null)), false);

        // Ranger expands the scripted resource before testing the filter's user.
        // For Bob the filter must have no effect. Use the script-free decision as the control.
        JsonObject other = sample.deepCopy();
        other.addProperty("user", "bob");
        runner.compare("service-audit/control", snapshot, List.of(new GreenplumParity.Query("other user", other)), false);
        JsonObject control = GreenplumParity.javaDecision(runner.currentJavaEngine(), null, other);
        var actual = runner.runCpp("service-audit/other-user", unsafe, List.of(JSON.toJson(other)), 0, false);
        if (actual.size() != 1 || !control.equals(JsonParser.parseString(actual.get(0))))
            throw new AssertionError("Scripted filter for Alice changed Bob's decision: " + actual);
    }
    private static void resultMetadata(GreenplumParity runner, JsonObject source, JsonObject sample) throws Exception {
        var snapshot = source.deepCopy();
        var policy = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
        policy.addProperty("isDenyAllElse",true);
        var policies = new JsonArray();
        policies.add(policy);
        snapshot.add("policies",policies);
        snapshot.add("pluginConfig",JSON.toJsonTree(Map.of("ranger.plugin.greenplum.super.users","rootUser")));
        var queries = new ArrayList<GreenplumParity.Query>();
        for (String user : List.of("alice","unlisted","rootUser")) {
            for (String permission : List.of("select","insert","_super_user")) {
                for (String mode : List.of("implicit","empty","singleton","multi")) {
                    var request = sample.deepCopy();
                    request.addProperty("user",user);
                    request.addProperty("accessType",permission);
                    var context = new JsonObject();
                    if (mode.equals("empty")) context.add("ALLACCESSTYPES",new JsonArray());
                    if (mode.equals("singleton")) context.add("ALLACCESSTYPES",JSON.toJsonTree(List.of(permission)));
                    if (mode.equals("multi")) context.add("ALLACCESSTYPES",JSON.toJsonTree(List.of("select","insert")));
                    request.add("context",context);
                    queries.add(new GreenplumParity.Query(user+"/"+permission+"/"+mode,request));
                }
            }
        }
        runner.compare("access/result-reason-and-additional-info",snapshot,queries,false);
    }
}
