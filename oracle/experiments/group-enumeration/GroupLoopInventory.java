import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.*;
import java.util.*;
import org.apache.ranger.plugin.policyengine.*;
import org.apache.ranger.plugin.util.ScriptEngineUtil;

public class GroupLoopInventory {
    public static void main(String[] args) throws Exception {
        var json = new ObjectMapper();
        var output = json.createObjectNode();
        for (var profile : json.readTree(Path.of(args[0]).toFile())) {
            var request = new RangerAccessRequestImpl();
            request.setUser("reader");
            var groups = new HashSet<String>();
            if (profile.path("groups").isArray()) {
                for (var value : profile.path("groups")) groups.add(value.isNull() ? null : value.asText());
            }
            request.setUserGroups(groups);
            request.setUserRoles(new HashSet<>());
            request.setResource(new RangerAccessResourceImpl(Map.of("database","db")));
            request.setAccessType("select");
            var evaluator = new RangerRequestScriptEvaluator(request,ScriptEngineUtil.createScriptEngine(null),false);
            var row = output.putObject(profile.path("name").asText());
            Object keys = evaluator.evaluateScript("var s='';for(var k in ctx.getUserGroups())s+=k+'|';s");
            Object values = evaluator.evaluateScript("var a=[];for(var g of ctx.getUserGroups())a.push(g===null?null:String(g));JSON.stringify(a)");
            if (!(keys instanceof String) || !(values instanceof String)) throw new AssertionError(profile);
            row.put("keys",(String)keys);
            row.set("values",json.readTree((String)values));
            row.put("keyClosure",String.valueOf(evaluator.evaluateScript("var a=[];for(let k in ctx.getUserGroups())a.push(function(){return k});a.map(function(f){return f()}).join('|')")));
            row.put("valueClosure",String.valueOf(evaluator.evaluateScript("var a=[];for(let g of ctx.getUserGroups())a.push(function(){return String(g)});a.map(function(f){return f()}).join('|')")));
        }
        Files.writeString(Path.of(args[1]),json.writerWithDefaultPrettyPrinter().writeValueAsString(output)+"\n");
    }
}
