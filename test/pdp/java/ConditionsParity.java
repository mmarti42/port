package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Exercise the same native condition at item and policy scope, preserving audit and policy attribution. */
final class ConditionsParity {
    static void run(GreenplumParity parity) throws Exception {
        JsonObject snapshot=parity.read("greenplum_conditions.json");
        var requests=GreenplumParity.fixtureQueries(snapshot);
        parity.compare("conditions/item",snapshot,requests,false);
        JsonObject policyConditions=snapshot.deepCopy();
        for(var raw:policyConditions.getAsJsonArray("policies")) {
            JsonObject policy=raw.getAsJsonObject();
            var item=policy.getAsJsonArray("policyItems").get(0).getAsJsonObject();
            policy.add("conditions",item.remove("conditions"));
        }
        parity.compare("conditions/policy",policyConditions,requests,false);
        JsonObject disabled=snapshot.deepCopy();
        disabled.add("pluginConfig",new Gson().toJsonTree(java.util.Map.of(
                "ranger.plugin.greenplum.policyengine.option.disable.custom.conditions","true")));
        parity.compare("conditions/disabled",disabled,requests,false);

        JsonObject actions=snapshot.deepCopy();
        JsonArray policies=new JsonArray();
        List<GreenplumParity.Query> unicode=new ArrayList<>();
        var gson=new Gson();
        var variants=List.of("I","İ","K","K","Σ","ΟΣ","A.Σ","A Σ","AΣ-B","AΣ1","AΣ’B","AΣ:B","𐐒Σ","AΣ\u0301","AΣ\uffffB","\u1ffc","AΣ\u200dB","AΣ-Σ");
        for(int i=0;i<variants.size();++i) {
            String pattern=variants.get(i);
            JsonObject p=snapshot.getAsJsonArray("policies").get(1).getAsJsonObject().deepCopy();
            p.addProperty("id",7000+i);
            p.getAsJsonObject("resources").getAsJsonObject("table").add("values",gson.toJsonTree(List.of("action"+i)));
            p.getAsJsonArray("policyItems").get(0).getAsJsonObject().getAsJsonArray("conditions").get(0)
                    .getAsJsonObject().add("values",gson.toJsonTree(List.of(pattern.toLowerCase(Locale.ENGLISH))));
            policies.add(p);
            for(String input:List.of(pattern,pattern+"A",pattern.replace('Σ','ς'),pattern.replace('Σ','σ'))) {
                var request=requests.get(0).request().deepCopy();
                request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table","action"+i);
                request.addProperty("action",input);
                unicode.add(new GreenplumParity.Query("action "+i+" "+input,request));
            }
        }
        actions.add("policies",policies);
        parity.compare("conditions/Unicode-actions",actions,unicode,false);
        simpleAndHive(parity,snapshot);
        tagsAndScriptDates(parity,snapshot);
        rawSchedules(parity,snapshot);
    }

    private static void rawSchedules(GreenplumParity parity, JsonObject snapshot) throws Exception {
        Gson gson = new Gson();
        JsonObject doc = snapshot.deepCopy();
        JsonObject original = doc.getAsJsonArray("policies").get(12).getAsJsonObject();
        var periods = new ArrayList<Object>();
        periods.add(Map.of());
        periods.add(Map.of("startTime","not a date","endTime","2025/03/01 00:00:00"));
        periods.add(Map.of("startTime","2025/02/30 00:00:00","endTime","also invalid"));
        periods.add(Map.of("startTime","2025/02/01 00:00:00","endTime","2025/01/01 00:00:00"));
        periods.add(Map.of("startTime","2025/01/31 48:00:00","endTime","2025/02/31 00:00:00"));
        for (String id : List.of("JST","CST","GMT-06:00","GMT+0530","GMT+000530","GMT-:30","GMT+05:3",
                "Etc/UTC","SystemV/AST4","SystemV/PST8PDT","invalid-zone"))
            periods.add(Map.of("timeZone",id,"startTime","2025/01/30 12:00:00","endTime","2025/01/30 14:00:00"));
        for (String id : List.of("SystemV/AST4ADT","SystemV/PST8PDT"))
            periods.add(Map.of("timeZone",id,"startTime","2025/07/01 12:00:00","endTime","2025/07/01 14:00:00"));
        for (String minutes : List.of("","+30","٣٠","0-40","*-3","0--40","1-2-3","30,","30 ,","*"))
            periods.add(Map.of("recurrences",List.of(Map.of("schedule",Map.of("minute",minutes,"hour",12,"dayOfMonth","*",
                    "month","*","year","*"),"interval",Map.of("minutes",15)))));
        periods.add(Map.of("recurrences",List.of(Map.of("schedule",Map.of("minute","10"),"interval",Map.of("days",-1)))));
        periods.add(Map.of("recurrences",List.of(Map.of("schedule",Map.of("month","10","minute","0"),"interval",Map.of()))));
        periods.add(Map.of("recurrences",List.of(Map.of("interval",Map.of("minutes",1)))));
        periods.add(Map.of("recurrences",List.of(Map.of())));
        periods.add(Map.of("recurrences",List.of(Map.of("schedule",Map.of("dayOfMonth","1","month","*","year","*"),
                "interval",Map.of("minutes",60)))));
        JsonArray policies = new JsonArray();
        var requests = new ArrayList<GreenplumParity.Query>();
        var template = GreenplumParity.fixtureQueries(snapshot).get(0).request();
        for (Object period : periods) {
            String table = "period_" + policies.size();
            var policy = original.deepCopy();
            policy.addProperty("name",table);
            policy.addProperty("id",70000+policies.size());
            policy.getAsJsonObject("resources").getAsJsonObject("table").add("values",gson.toJsonTree(List.of(table)));
            var condition = policy.getAsJsonArray("policyItems").get(0).getAsJsonObject().getAsJsonArray("conditions").get(0).getAsJsonObject();
            condition.add("values",gson.toJsonTree(List.of(gson.toJson(period))));
            policies.add(policy);
            for (String at : List.of("20250130-03:30","20250130-06:30","20250130-12:00","20250130-12:30","20250130-12:45",
                    "20250130-16:30","20250130-18:00","20250130-20:30","20250201-00:00","20250202-00:00","20250228-00:00",
                    "20250302-00:00","20250701-15:30","20250701-19:30","21050101-12:30")) {
                var request = template.deepCopy();
                request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", table);
                request.addProperty("accessTime",at+":00.000+0000");
                requests.add(new GreenplumParity.Query(table+"/"+at,request));
            }
        }
        doc.add("policies",policies);
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger("org.apache.ranger.plugin");
        var previous = logger.getLevel();
        try {
            logger.setLevel(ch.qos.logback.classic.Level.OFF);
            parity.compare("conditions/raw-validity", doc, requests, false);
        } finally {
            logger.setLevel(previous);
        }
    }

    private static void simpleAndHive(GreenplumParity parity,JsonObject snapshot) throws Exception {
        Gson gson=new Gson();
        for(var name:List.of("RangerSimpleMatcher","RangerHiveResourcesAccessedTogetherCondition",
                             "RangerHiveResourcesNotAccessedTogetherCondition")) {
            JsonObject doc=snapshot.deepCopy();
            var definition=doc.getAsJsonObject("serviceDef").getAsJsonArray("policyConditions").get(0).getAsJsonObject();
            definition.addProperty("evaluator","org.apache.ranger.plugin.conditionevaluator."+name);
            definition.add("evaluatorOptions",gson.toJsonTree(java.util.Map.of("CONTEXT_NAME","country")));
            var item=doc.getAsJsonArray("policies").get(0).getAsJsonObject().getAsJsonArray("policyItems").get(0).getAsJsonObject();
            item.getAsJsonArray("conditions").get(0).getAsJsonObject().add("values",gson.toJsonTree(List.of("E?","prefix*")));
            var requests=new ArrayList<GreenplumParity.Query>();
            for(String country:List.of("EU","E𐐒","eu","prefix-suffix","","none")) {
                var r=GreenplumParity.fixtureQueries(snapshot).get(0).request().deepCopy();
                r.add("context",gson.toJsonTree(java.util.Map.of("country",country)));
                boolean allowed=!name.equals("RangerSimpleMatcher") || country.equals("EU") || country.startsWith("prefix");
                requests.add(new GreenplumParity.Query(name+"/"+country,r,null,allowed));
            }
            parity.compare("conditions/"+name,doc,requests,false);
        }
    }

    private static void tagsAndScriptDates(GreenplumParity parity,JsonObject snapshot) throws Exception {
        Gson gson=new Gson();
        for(int assigned=0;assigned<=2;++assigned) {
            JsonObject tagged=snapshot.deepCopy();
            JsonObject doc=parity.read("tag-dates/tags.json");
            JsonObject resource=doc.getAsJsonArray("serviceResources").get(0).getAsJsonObject().deepCopy();
            JsonObject elem=new JsonObject();
            for(var key:List.of("database","schema","table")) {
                var part=new JsonObject();
                part.add("values",gson.toJsonTree(key.equals("database")?List.of("warehouse"):key.equals("schema")?
                        List.of("public"):List.of("any_tag","all_tags","no_tag")));
                elem.add(key,part);
            }
            resource.add("resourceElements",elem);
            doc.add("serviceResources",gson.toJsonTree(List.of(resource)));
            doc.add("tags",JsonParser.parseString("{\"1\":{\"id\":1,\"type\":\"PII\"},\"2\":{\"id\":2,\"type\":\"SENSITIVE\"}}"));
            JsonObject ids=new JsonObject();
            ids.add("1",gson.toJsonTree(List.of(1,2).subList(0,assigned)));
            doc.add("resourceToTagIds",ids);
            tagged.add("serviceTags",doc);
            var requests=new ArrayList<GreenplumParity.Query>();
            for(var q:GreenplumParity.fixtureQueries(snapshot)) {
                String table=q.request().getAsJsonObject("resource").getAsJsonObject("elements").get("table").getAsString();
                if (!List.of("any_tag","no_tag","all_tags").contains(table)) continue;
                boolean allowed=table.equals("any_tag")?assigned>=1:table.equals("no_tag")?assigned==0:assigned==2;
                requests.add(new GreenplumParity.Query(q.name(),q.request(),null,allowed));
            }
            parity.compare("conditions/tag-set-"+assigned,tagged,requests,false);
        }
        JsonObject dates=parity.read("tag-dates/policies.json");
        dates.add("serviceTags",parity.read("tag-dates/tags.json"));
        JsonObject denial=JsonParser.parseString("{\"isAllowed\":false,\"isAccessDetermined\":true,\"isAudited\":true,"+
                "\"policyId\":64201,\"policyVersion\":4,\"reason\":\"JavaScript execution is disabled\"}").getAsJsonObject();
        for(String profile:List.of("utc","kolkata")) {
            var queries=new ArrayList<GreenplumParity.Query>();
            for(var raw:parity.read("tag-dates/http-"+profile+".json").getAsJsonArray("cases")) {
                var body=JsonParser.parseString(raw.getAsJsonObject().get("body").getAsString()).getAsJsonObject();
                var wire=body.getAsJsonObject("access");
                var req=new JsonObject();
                String db=wire.getAsJsonObject("resource").get("name").getAsString().substring("database:".length());
                req.add("resource",gson.toJsonTree(java.util.Map.of("elements",java.util.Map.of("database",db))));
                req.add("user",body.getAsJsonObject("user").get("name"));
                req.add("accessType",wire.getAsJsonArray("permissions").get(0));
                req.add("context",body.getAsJsonObject("context").get("additionalInfo"));
                queries.add(new GreenplumParity.Query(body.get("requestId").getAsString(),req,denial,null));
            }
            parity.compare("tag-dates/disabled-"+profile,dates,queries,false);
        }
    }
}
