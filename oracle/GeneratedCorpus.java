package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Deterministic inputs only. No policy semantics or expected decisions are
 * encoded here. Each engine independently consumes the serialized documents. */
public final class GeneratedCorpus {
    private static final Gson gson = new Gson();
    private static final String before = "2025-01-31T23:59:59.999Z";
    private static final String start = "2025-02-01T00:00:00.000Z";
    private static final String end = "2025-02-01T00:01:00.000Z";
    private static final String after = "2025-02-01T00:01:00.001Z";
    private static final List<String> users = List.of("reader", "member", "nested", "excluded", "other");

    record Family(String type, String parent, List<String> permissions) {}
    // Object types and privileges are input to the service definition, just
    // like a custom Greenplum service definition exported by a Ranger Admin.
    private static final List<Family> families = List.of(
        new Family("database", "", List.of("connect", "create", "temporary")),
        new Family("schema", "database", List.of("usage", "create")),
        new Family("table", "schema", List.of("select", "insert", "update", "delete", "truncate", "references", "trigger")),
        new Family("column", "table", List.of("select", "insert", "update", "references")),
        new Family("sequence", "schema", List.of("select", "update", "usage")),
        new Family("function", "schema", List.of("execute")),
        new Family("type", "schema", List.of("usage")),
        new Family("language", "database", List.of("usage")),
        new Family("protocol", "database", List.of("select", "insert")),
        new Family("tablespace", "", List.of("create")),
        new Family("foreignserver", "database", List.of("usage")),
        new Family("foreigndatawrapper", "database", List.of("usage"))
    );

    private static Map<String,String> elements(String type,String leaf) {
        Map<String,String> keys = new LinkedHashMap<>();
        if (!type.equals("tablespace")) keys.put("database","warehouse");
        if (type.equals("schema") || List.of("table","column","sequence","function","type").contains(type)) keys.put("schema","sales");
        if (type.equals("column")) keys.put("table","orders");
        keys.put(type,leaf);
        return keys;
    }
    private static Map<String,Object> resources(Map<String,String> elements) {
        Map<String,Object> result = new LinkedHashMap<>();
        elements.forEach((name,value) -> result.put(name,Map.of("values",List.of(value))));
        return result;
    }
    private static Map<String,Object> item(String subjects,List<String> names,List<String> rights) {
        return Map.of(subjects,names,"accesses",rights.stream().map(name->Map.of("type",name)).toList());
    }
    private static JsonObject policy(long id,Map<String,Object> resources) {
        return gson.toJsonTree(Map.of("id",id,"name","corpus-"+id,"version",id+3,"resources",resources,
                "isEnabled",true,"isAuditEnabled",true)).getAsJsonObject();
    }
    private static void put(JsonObject p,String key,Object value){p.add(key,gson.toJsonTree(value));}

    private static JsonObject document() {
        List<Object> resources = new ArrayList<>(), rights = new ArrayList<>();
        List<String> accessNames = new ArrayList<>();
        int id=0;
        for(Family family: families) {
            Map<String,Object> spec = new LinkedHashMap<>();
            spec.put("itemId",++id); spec.put("name",family.type()); spec.put("type","string");
            spec.put("level",elements(family.type(),"sample").size()*10);
            spec.put("mandatory",true); spec.put("isValidLeaf",true);
            if (!family.parent().isEmpty()) spec.put("parent",family.parent());
            resources.add(spec);
            for(String right: family.permissions()) if (!accessNames.contains(right)) accessNames.add(right);
        }
        for(String right:accessNames) rights.add(Map.of("name",right,"itemId",rights.size()+1));
        Map<String,Object> roles = Map.of("serviceName","gpdb_dev","roleVersion",1,"rangerRoles",List.of(
            Map.of("name","analyst","roles",List.of(Map.of("name","team"))),
            Map.of("name","team","groups",List.of(Map.of("name","team_group")))));
        return gson.toJsonTree(Map.of("serviceName","gpdb_dev","serviceId",100,"policyVersion",42,"roles",roles,"oracleOnly",true,
                "serviceDef",Map.of("id",100,"name","greenplum","updateTime","2025-05-01T00:00:00Z",
                "resources",resources,"accessTypes",rights,"options",Map.of("enableDenyAndExceptionsInPolicies","true")))).getAsJsonObject();
    }
    private static JsonObject request(String user,String right,Map<String,String> keys,String at,String scope) {
        List<String> groups=switch(user) {case "member","excluded"->List.of("staff");case "nested"->List.of("team_group");default->List.of();};
        String name=user+" "+right+" "+keys+" "+at+" "+scope;
        JsonObject scenario = gson.toJsonTree(Map.of("name",name,"request",Map.of("user",user,"userGroups",groups,"accessType",right,
                "resource",Map.of("elements",keys,"ownerUser","reader"),"accessTime",at,"resourceMatchingScope",scope))).getAsJsonObject();
        scenario.add("result",new JsonObject());
        return scenario;
    }

    @Test public void greenplumCorpus() throws Exception {
        Path output=Path.of("/results/generated");
        Files.createDirectories(output);
        JsonArray policies=new JsonArray(), tests=new JsonArray();
        for(Family family:families) {
            JsonObject p=policy(1000+policies.size(),resources(elements(family.type(),"sample")));
            put(p,"policyItems",List.of(item("users",List.of("reader"),family.permissions())));
            policies.add(p);
            for(String right:family.permissions()) for(String user:List.of("reader","other")) for(String leaf:List.of("sample","outside"))
                tests.add(request(user,right,elements(family.type(),leaf),start,"SELF"));
        }
        run(output,"object_rights",policies,tests);

        JsonObject allow=policy(2021,resources(elements("table","order*")));
        put(allow,"policyItems",List.of(item("groups",List.of("staff"),List.of("select","update")),item("users",List.of("{OWNER}"),List.of("select")),item("roles",List.of("analyst"),List.of("select"))));
        put(allow,"allowExceptions",List.of(item("users",List.of("excluded"),List.of("select"))));
        JsonObject deny=policy(2022,resources(elements("table","orders")));
        put(deny,"denyPolicyItems",List.of(item("groups",List.of("staff"),List.of("select"))));
        put(deny,"denyExceptions",List.of(item("users",List.of("member"),List.of("select"))));
        JsonObject override=policy(2023,resources(elements("table","orders")));
        override.addProperty("policyPriority",1);
        put(override,"policyItems",List.of(item("groups",List.of("public"),List.of("select"))));
        JsonObject denyElse=allow.deepCopy(); denyElse.addProperty("isDenyAllElse",true);
        put(denyElse,"additionalResources",List.of(resources(elements("table","returns"))));
        JsonObject scheduled=deny.deepCopy();
        put(scheduled,"validitySchedules",List.of(Map.of("startTime","2025/02/01 00:00:00","endTime","2025/02/01 00:01:00","timeZone","UTC")));
        JsonObject excludes=policy(2024,resources(elements("table","returns")));
        excludes.getAsJsonObject("resources").getAsJsonObject("table").addProperty("isExcludes",true);
        put(excludes,"policyItems",List.of(item("groups",List.of("public"),List.of("update"))));
        JsonObject disabled=override.deepCopy();disabled.addProperty("isEnabled",false);
        Map<String,List<JsonObject>> variants = new LinkedHashMap<>();
        variants.put("empty",List.of()); variants.put("single",List.of(allow));
        variants.put("allow_deny",List.of(allow,deny)); variants.put("override",List.of(allow,deny,override));
        variants.put("disabled_override",List.of(allow,deny,disabled)); variants.put("deny_else",List.of(denyElse,deny));
        variants.put("excluded_resource",List.of(allow,excludes)); variants.put("schedule",List.of(allow,scheduled));
        for(var variant:variants.entrySet()) {
            tests=new JsonArray();
            List<String> times=variant.getKey().equals("schedule") ? List.of(before,start,end,after) : List.of(start);
            for(String at:times) for(String user:users) for(String right:List.of("select","update","_any")) {
                for(String leaf:List.of("orders","orders_new","returns","other"))
                    tests.add(request(user,right,elements("table",leaf),at,"SELF"));
                for(String scope:List.of("SELF","SELF_OR_DESCENDANTS"))
                    tests.add(request(user,right,elements("schema","sales"),at,scope));
            }
            run(output,variant.getKey(),gson.toJsonTree(variant.getValue()).getAsJsonArray(),tests);
        }
    }
    private static void run(Path output,String variant,JsonArray policies,JsonArray tests) throws Exception {
        String name="greenplum_generated_"+variant+".json";
        JsonObject fixture=document();
        fixture.add("policies",policies);fixture.add("tests",tests);
        Files.writeString(output.resolve(name),gson.toJson(fixture));
        TagsOracle.runServiceSuite(name,fixture);
    }
}
