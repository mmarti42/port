import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator;
import org.apache.ranger.plugin.util.ScriptEngineUtil;

/** Pinned Ranger/Rhino observations, including the Java host boundary. */
public final class GroupEnumerationOracle {
    public static void main(String[] args) throws Exception {
        ObjectMapper json = new ObjectMapper();
        var request = new RangerAccessRequestImpl();
        request.setUser("alice");
        request.setUserGroups(new HashSet<>(List.of("staff")));
        request.setUserRoles(new HashSet<>());
        request.setResource(new RangerAccessResourceImpl(Map.of("database", "db")));
        request.setAccessType("select");
        var engine = ScriptEngineUtil.createScriptEngine(null);
        JsonNode cases = json.readTree(Path.of(args[0]).toFile());
        if (cases.size() != 33) {
            throw new AssertionError("Expected 33 frozen group-host controls, got " + cases.size());
        }
        var output = json.createArrayNode();
        for (JsonNode row : cases) {
            var evaluator = new RangerRequestScriptEvaluator(request, engine, false);
            evaluator.evaluateConditionScript(row.path("script").asText());
            boolean actual = evaluator.getResult();
            var observation = output.addObject();
            observation.put("name", row.path("name").asText());
            observation.put("allow", actual);
            if (actual != row.path("allow").asBoolean()) {
                throw new AssertionError(observation + " expected " + row.path("allow"));
            }
        }
        // The complete ordered list is observable through the actual Java
        // wrapper. No implementation in the native engine invokes Java APIs.
        var evaluator = new RangerRequestScriptEvaluator(request, engine, false);
        var names = evaluator.evaluateScript(
                "var a=[];for(var k in ctx.getUserGroups())a.push(k);a.join(',')");
        String expected = "getClass,wait,notifyAll,notify,remove,empty,iterator,removeAll,"
                + "stream,hashCode,toArray,parallelStream,class,add,spliterator,forEach,"
                + "containsAll,isEmpty,clear,removeIf,contains,size,addAll,equals,toString,retainAll";
        if (!expected.equals(names)) {
            throw new AssertionError("JavaMembers.getIds order changed: " + names);
        }
        var receipt = json.createObjectNode();
        receipt.put("javaVersion", System.getProperty("java.version"));
        receipt.put("members", names.toString());
        receipt.set("cases", output);
        Files.writeString(Path.of(args[1]), json.writerWithDefaultPrettyPrinter().writeValueAsString(receipt));
        System.out.println("GROUP_HOST_CONTROLS " + cases.size() + "/" + cases.size() + " actual Ranger conditions");
    }
}
