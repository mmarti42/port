package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

final class ZoneOrderParity {
    private static final Gson JSON = new Gson();

    static void run(GreenplumParity runner) throws Exception {
        JsonObject base = runner.read("greenplum_access.json");
        trieCandidateContext(runner,base);
        var template = base.getAsJsonArray("policies").get(0).getAsJsonObject();
        var source = GreenplumParity.fixtureQueries(base).get(0).request();
        for (int count : List.of(3, 10, 12, 24)) {
            for (boolean reverse : List.of(false, true)) {
                var snapshot = base.deepCopy();
                snapshot.add("policies", new JsonArray());
                var typed = JSON.toJsonTree(Map.of("resources",List.of(Map.of("name","database"),Map.of("name","schema"),
                        Map.of("name","table")), "accessTypes",List.of(Map.of("name","select")))).getAsJsonObject();
                snapshot.getAsJsonObject("serviceDef").add("rowFilterDef",typed.deepCopy());
                typed.add("maskTypes",JSON.toJsonTree(List.of(Map.of("itemId",1,"name","CUSTOM"))));
                snapshot.getAsJsonObject("serviceDef").add("dataMaskDef",typed);
                var zones = new JsonObject();
                var order = new ArrayList<Integer>();
                for (int i = 0; i < count; ++i) order.add(i);
                if (reverse) Collections.reverse(order);
                for (int idx : order) {
                    var name = new StringBuilder();
                    for (int bit = 0; bit < 5; ++bit) name.append((idx & (1 << bit)) == 0 ? "Aa" : "BB");
                    var zone = new JsonObject();
                    zone.addProperty("zoneName", name.toString());
                    zone.add("resources", JSON.toJsonTree(List.of(Map.of("database", List.of("analytics")))));
                    var policies = new JsonArray();
                    var policy = template.deepCopy();
                    policy.addProperty("id", 100 + idx);
                    policies.add(policy);
                    for (int kind=1; kind<=2; kind++) {
                        var obligation = policy.deepCopy();
                        obligation.addProperty("id", 100*(kind+1)+idx);
                        obligation.addProperty("policyType",kind);
                        var items = obligation.remove("policyItems").getAsJsonArray();
                        var item = items.get(0).getAsJsonObject();
                        if (kind == 1) item.add("dataMaskInfo",JSON.toJsonTree(Map.of("dataMaskType","CUSTOM","valueExpr","mask_"+idx)));
                        else item.add("rowFilterInfo",JSON.toJsonTree(Map.of("filterExpr","zone_id = "+idx)));
                        obligation.add(kind==1?"dataMaskPolicyItems":"rowFilterPolicyItems",items);
                        policies.add(obligation);
                    }
                    zone.add("policies", policies);
                    zones.add(name.toString(), zone);
                }
                snapshot.add("securityZones", zones);
                var checks = new ArrayList<GreenplumParity.Query>();
                for (boolean empty : List.of(false, true)) for (String access : List.of("_any", "select")) {
                    var request = source.deepCopy();
                    if (empty) request.getAsJsonObject("resource").add("elements", new JsonObject());
                    request.addProperty("accessType", access);
                    checks.add(new GreenplumParity.Query("empty=" + empty + "/" + access, request));
                }
                String label = "zones/overlap-" + count + "-" + reverse;
                var collision = checks.remove(0).request();
                runner.compare(label + "/fixed", snapshot, checks, false);
                compareActualWinner(runner,label,snapshot,collision,count==3 && !reverse);
            }
        }
    }

    private static void trieCandidateContext(GreenplumParity runner, JsonObject base) throws Exception {
        JsonObject snapshot=base.deepCopy();
        var def = snapshot.getAsJsonObject("serviceDef");
        def.add("policyConditions",JSON.toJsonTree(List.of(Map.of("itemId",911,"name","zone-context","evaluator",
            "org.apache.ranger.plugin.conditionevaluator.RangerContextAttributeValueInCondition",
            "evaluatorOptions",Map.of("attributeName","RESOURCE_ZONE_NAMES")))));
        var policy=snapshot.getAsJsonArray("policies").get(0).getAsJsonObject().deepCopy();
        policy.add("resources",JSON.toJsonTree(Map.of("database",Map.of("values",List.of("*")))));
        policy.add("policyItems",JSON.toJsonTree(List.of(Map.of("groups",List.of("public"),"accesses",List.of(Map.of("type","select")),
            "conditions",List.of(Map.of("type","zone-context","values",List.of("unmatched")))))));
        snapshot.add("policies",JSON.toJsonTree(List.of(policy)));
        snapshot.add("securityZones",JSON.toJsonTree(Map.of("z",Map.of("zoneName","z","policies",List.of(),
            "resources",List.of(Map.of("database",List.of("pre*POST")))))));
        List<GreenplumParity.Query> queries=new ArrayList<>();
        for(String db:List.of("other","PREFIX","pre_between_post")) {
            var input=JSON.toJsonTree(Map.of("user","alice","accessType","select","resource",Map.of("elements",Map.of("database",db)))).getAsJsonObject();
            queries.add(new GreenplumParity.Query(db,input,null,db.equals("other")));
        }
        runner.compare("zones/null-empty-and-selected-context",snapshot,queries,false);
        var core=((RangerPolicyEngineImpl)runner.currentJavaEngine()).getPolicyEngine();
        if (core.getMatchedZonesForResourceAndChildren(Map.of("database","other"))!=null ||
                !java.util.Set.of().equals(core.getMatchedZonesForResourceAndChildren(Map.of("database","PREFIX"))) ||
                !java.util.Set.of("z").equals(core.getMatchedZonesForResourceAndChildren(Map.of("database","pre_between_post"))))
            throw new AssertionError("Unexpected Java trie candidate context");
    }

    // RangerResourceTrie stores zone-matcher objects in a HashSet. These objects use
    // Object.hashCode(). With colliding zone names, an independent engine can traverse the
    // same input in a different order. Require a live, whole-result witness for all 3 types
    // on one and the same Java installation; no metadata or obligations are ignored.
    private static void compareActualWinner(GreenplumParity runner,String label,JsonObject snapshot,
                                            JsonObject input,boolean demonstrateVariation) throws Exception {
        List<JsonObject> requests = new ArrayList<>();
        for (int kind=0;kind<3;kind++) {
            var request = input.deepCopy();
            request.addProperty("policyType",kind);
            request.addProperty("accessTime","20250201-00:00:00.000+0000");
            requests.add(request);
        }
        var actual = runner.runCpp(label,snapshot,requests.stream().map(JSON::toJson).toList(),0,false)
                .stream().map(line -> JsonParser.parseString(line).getAsJsonObject()).toList();
        if (actual.size()!=3 || actual.get(1).get("additionalInfo").isJsonNull() || actual.get(2).get("additionalInfo").isJsonNull())
            throw new AssertionError("Fixture must return different mask and row filter per zone: "+actual);
        boolean witnessed = false;
        var winners = new TreeSet<String>();
        for (int i=0;i<512;i++) {
            var engine = runner.currentJavaEngine();
            var reference = requests.stream().map(q -> GreenplumParity.javaDecision(engine,null,q.deepCopy())).toList();
            winners.add(reference.get(0).get("zoneName").getAsString());
            witnessed |= actual.equals(reference);
            if (witnessed && (!demonstrateVariation || (i>=31 && winners.size()>1))) break;
        }
        if (!witnessed || (demonstrateVariation && winners.size()<2))
            throw new AssertionError(label+" lacks live Java evidence for "+actual+"; observed zones "+winners);
        runner.addZoneComparisons(actual.size());
        System.out.println(label+"/overlap: complete Java witness for ACCESS, DATAMASK and ROWFILTER; observed zones "+winners);
    }
}
