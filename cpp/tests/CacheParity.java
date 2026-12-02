package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

/** Audit cache, trie prefilter, and lookup-independent snapshot behavior on public methods. */
final class CacheParity {
    private static final Gson JSON = new Gson();
    private static final String OPT = "ranger.plugin.greenplum.policyengine.option.";
    static void run(GreenplumParity runner) throws Exception {
        JsonObject base = runner.read("evaluator-state/full.json");
        base.remove("securityZones");
        base.remove("tagPolicies");
        // Audit one resource ACCESS policy, but no typed policies. This reveals cache hits across kinds.
        var first = base.getAsJsonArray("policies").get(0).getAsJsonObject();
        first.getAsJsonObject("resources").getAsJsonObject("database").add("values",JSON.toJsonTree(List.of("a","b","c")));
        JsonArray policies = new JsonArray();
        policies.add(first);
        base.add("policies",policies);
        for (boolean trieOff : List.of(false,true)) for (boolean cache : List.of(false,true)) {
            JsonObject snapshot = base.deepCopy();
            snapshot.add("pluginConfig", JSON.toJsonTree(Map.of(OPT+"disable.trie.lookup.prefilter",trieOff,
                    OPT+"cache.audit.results",cache,"ranger.plugin.gpdb_dev.policyengine.auditcachesize",2)));
            List<GreenplumParity.Query> calls = new ArrayList<>();
            for (String pattern : List.of("a0","a1","b0","a2","c0","b1","a1","b0","a1","c2","a0")) {
                var input = request(pattern.substring(0,1),Character.digit(pattern.charAt(1),10));
                calls.add(new GreenplumParity.Query(pattern,input));
            }
            runner.compare("trie-and-audit-cache/"+trieOff+"-"+cache,snapshot,calls,false);
            var engine = runner.currentJavaEngine();
            GreenplumParity.javaDecision(engine,null,request("a",0));
            var pool = Executors.newFixedThreadPool(8);
            try {
                List<Callable<Boolean>> tasks = new ArrayList<>();
                for (int i=0;i<320;i++) tasks.add(() ->
                        GreenplumParity.javaDecision(engine,null,request("a",1)).get("isAudited").getAsBoolean());
                for (var answer : pool.invokeAll(tasks))
                    if (answer.get() != (trieOff && cache)) throw new AssertionError("Unexpected concurrent Java audit cache state");
            } finally { pool.shutdown(); }
        }
        Map<String,Map<String,Boolean>> layouts = Map.of(
                "default",Map.of(),
                "disabled",Map.of(OPT+"disable.trie.lookup.prefilter",true),
                "resource-retrieval",Map.of(OPT+"optimize.trie.for.retrieval",true),
                "tag-space",Map.of(OPT+"optimize.tag.trie.for.space",true),
                "resource-space-tag-retrieval",Map.of(OPT+"optimize.trie.for.space",true,OPT+"optimize.tag.trie.for.retrieval",true),
                "separate-matchers",Map.of(OPT+"enable.resourcematcher.reuse",false));
        for (var layout : layouts.entrySet()) {
            var tagged = runner.read("evaluator-state/full.json");
            tagged.add("serviceTags",runner.read("evaluator-state/tags.json"));
            tagged.add("pluginConfig",JSON.toJsonTree(layout.getValue()));
            var rights = new ArrayList<ACLParity.Case>();
            var reads = new ArrayList<GreenplumParity.Query>();
            for (String db : List.of("sales","classified","plain","research","classified")) {
                for (int kind=0;kind<3;kind++) for (String user : List.of("tag_reader","reader")) {
                    var input = request(db,kind);
                    input.addProperty("user",user);
                    input.addProperty("accessType","READ");
                    reads.add(new GreenplumParity.Query(db+"/"+user+"/"+kind,input));
                }
                var resource = request(db,0);
                resource.remove("policyType");
                rights.add(new ACLParity.Case(resource,null));
            }
            runner.compare("trie-and-audit-cache/tag-access/"+layout.getKey(),tagged,reads,false);
            ACLParity.compare(runner,"trie-and-audit-cache/tag-acls/"+layout.getKey(),tagged,rights);
            if (layout.getKey().equals("disabled")) checkGuard(runner,tagged);
        }
    }

    private static void checkGuard(GreenplumParity runner, JsonObject configured) throws Exception {
        var snapshot = configured.deepCopy();
        for (var entry : snapshot.getAsJsonObject("tagPolicies").getAsJsonArray("policies"))
            entry.getAsJsonObject().getAsJsonObject("resources").getAsJsonObject("tag")
                    .add("values",JSON.toJsonTree(List.of("unassigned-tag")));
        List<String> requests = List.of(JSON.toJson(request("classified",0)), JSON.toJson(request("classified",1)),
                JSON.toJson(request("classified",2)));
        for (boolean acl : List.of(false,true)) {
            var responses = runner.runCpp("trie/tag scope guard",snapshot,requests,1,acl);
            if (responses.size() != requests.size()) throw new AssertionError("Incomplete tag diagnostic");
            for (var response : responses)
                if (!JsonParser.parseString(response).getAsJsonObject().get("error").getAsString()
                        .equals("tag policy applicability is ambiguous with trie lookup disabled"))
                    throw new AssertionError("Unexpected tag diagnostic");
        }
        System.out.println("Trie/tag scope guard: 6 fail-closed contract checks.");
    }

    private static JsonObject request(String db, int kind) {
        return JSON.toJsonTree(Map.of("resource",Map.of("elements",Map.of("database",db)),
                "user",kind == 0 ? "reader" : "other", "accessType","select","policyType",kind,
                "accessTime","20250201-00:00:00.000+0000")).getAsJsonObject();
    }
}
