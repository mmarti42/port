import com.google.gson.*;
import java.nio.file.*;
import java.util.List;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.ScriptEngineUtil;

/** Public embedded authorizer, with request DTOs decoded by Ranger's HTTP layer. */
public final class ContextBeanCorpus {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();

    private static JsonObject object(Object... fields) {
        JsonObject result = new JsonObject();
        for (int i = 0; i < fields.length; i += 2) {
            result.add((String) fields[i], JSON.toJsonTree(fields[i + 1]));
        }
        return result;
    }

    private static String wire(JsonObject body) {
        String text = JSON.toJson(body);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char unit = text.charAt(i);
            if (Character.isSurrogate(unit)) out.append(String.format("\\u%04x", (int) unit));
            else out.append(unit);
        }
        return out.toString();
    }

    private static void optional(JsonObject target, String key, JsonObject source, String field) {
        if (source.has(field)) target.add(key, source.get(field));
    }

    private static void nativeValues(String mode, Path suite, Path dest, RangerServiceDef definition) throws Exception {
        JsonObject spec = JsonParser.parseString(Files.readString(suite.resolve("native.json"))).getAsJsonObject();
        JsonObject observed = new JsonObject();
        var engine = ScriptEngineUtil.createScriptEngine(null);
        for (var profile : spec.getAsJsonObject("profiles").entrySet()) {
            JsonObject input = profile.getValue().getAsJsonObject();
            var resource = new RangerAccessResourceImpl();
            resource.setServiceDef(definition);
            var request = new RangerAccessRequestImpl();
            request.setResource(resource);
            request.setAccessType("select");
            request.setUser("alice");
            if (input.has("sessionId")) request.setSessionId(input.get("sessionId").getAsString());
            if (input.has("database")) {
                resource.setValue("database", input.get("database").getAsString());
                RangerAccessRequestUtil.setCurrentResourceInContext(request.getContext(), resource);
            }
            var context = new RangerRequestScriptEvaluator(request, engine, false);
            for (var condition : spec.getAsJsonObject("conditions").entrySet()) {
                Object result = context.evaluateConditionScript(condition.getValue().getAsString());
                if (!(result instanceof Boolean)) throw new AssertionError(condition.getKey() + ": " + result);
                observed.addProperty(profile.getKey() + "/" + condition.getKey(), (Boolean) result);
            }
        }
        Files.writeString(dest.resolve("native-results.json"), JSON.toJson(observed));
        if (mode.equals("verify") && !observed.equals(JsonParser.parseString(Files.readString(suite.resolve("native-results.json"))))) {
            throw new AssertionError("native context bean results changed");
        }
        System.out.println("CTX_BEAN_NATIVE " + observed.size());
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[1]), suite = root.resolve("requestscripts/ctx-beans");
        Path dest = Files.createDirectories(Path.of(args[2]).resolve("ctx-beans"));
        JsonObject policies = JsonParser.parseString(Files.readString(root.resolve("requestscripts/string-identities/policies.json"))).getAsJsonObject();
        JsonObject template = policies.getAsJsonArray("policies").get(0).getAsJsonObject();
        JsonObject spec = JsonParser.parseString(Files.readString(suite.resolve("inputs.json"))).getAsJsonObject();
        JsonArray selected = new JsonArray(), cases = new JsonArray();
        policies.add("policies", selected);
        for (var condition : spec.getAsJsonObject("conditions").entrySet()) {
            String name = condition.getKey();
            JsonObject policy = template.deepCopy();
            policy.addProperty("name", name);
            policy.addProperty("id", 95200 + selected.size());
            policy.getAsJsonObject("resources").getAsJsonObject("database").add("values", JSON.toJsonTree(List.of(name)));
            policy.getAsJsonArray("policyItems").get(0).getAsJsonObject().getAsJsonArray("conditions").get(0).getAsJsonObject()
                .add("values", JSON.toJsonTree(List.of(condition.getValue())));
            selected.add(policy);
            for (var entry : spec.getAsJsonObject("profiles").entrySet()) {
                JsonObject p = entry.getValue().getAsJsonObject();
                String id = name + "/" + entry.getKey();
                JsonObject who = object("name", p.get("user"));
                optional(who, "groups", p, "groups");
                JsonObject access = object("resource", object("name", "database:" + name), "permissions", List.of("select"));
                optional(access, "action", p, "action");
                JsonObject context = object("serviceName", policies.get("serviceName"), "accessTime", 1738368000000L);
                optional(context, "clientIpAddress", p, "ip");
                if (p.has("sessionId")) context.add("additionalInfo", object("sessionId", p.get("sessionId")));
                JsonObject body = object("requestId", id, "user", who, "access", access, "context", context);
                cases.add(object("name", id, "caller", "delegate", "path", "/authz/v1/authorize", "body", wire(body), "expected", new JsonObject()));
            }
        }
        JsonObject inputs = object("snapshot", "policies.json", "cases", cases);
        GreenplumInteractionCorpus.compareOrRecord(args[0], suite, dest, policies, inputs);
        if (args[0].equals("verify")) {
            Path cache = Files.createDirectories(dest.resolve("cache"));
            FunctionSyntaxCacheHTTP.run(inputs, policies, cache, (phase, observed) ->
                System.out.println("CTX_BEAN_CACHE " + phase + " " + observed.size()));
        }
        nativeValues(args[0], suite, dest, JSON.fromJson(policies.get("serviceDef"), RangerServiceDef.class));
    }
}
