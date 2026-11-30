import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import org.apache.ranger.plugin.util.ScriptEngineUtil;
import org.mozilla.javascript.Context;

/** Run the same snapshot on fresh Ranger authorizers with different JVM defaults. */
public final class FunctionLocaleMessages {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final String BUNDLE = "org.mozilla.javascript.resources.Messages";

    public String contextLocale() { return Context.getCurrentContext().getLocale().toLanguageTag(); }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[1]);
        Path suite = root.resolve("requestscripts/function-locale-messages");
        JsonObject spec = read(suite.resolve("messages.json"));
        var rhino = Context.class.getPackage().getImplementationVersion();
        if (!"1.9.1".equals(rhino)) throw new AssertionError("unexpected Rhino version " + rhino);
        System.out.println("RHINO_JAR " + rhino + " " + Context.class.getProtectionDomain().getCodeSource().getLocation());
        if (args[0].equals("bundles")) {
            Locale before = Locale.getDefault();
            try {
                for (String tag : spec.getAsJsonObject("bundles").keySet()) {
                    Locale.setDefault(Locale.forLanguageTag(tag));
                    checkMessages(spec);
                }
            } finally { Locale.setDefault(before); }
            return;
        }
        if (!List.of("record","verify").contains(args[0])) throw new IllegalArgumentException("record|verify|bundles");
        String locale = Locale.getDefault().toLanguageTag();
        String resolved = checkMessages(spec);
        Path output = Files.createDirectories(Path.of(args[2]).resolve(locale));
        JsonObject snapshot = read(root.resolve("requestscripts/string-identities/policies.json"));
        JsonObject prototype = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
        JsonArray policies = new JsonArray(), requests = new JsonArray();
        snapshot.add("policies", policies);
        Set<String> allowed = new HashSet<>();
        for (var entry : spec.getAsJsonArray("bodies")) {
            var test = entry.getAsJsonObject();
            var translations = spec.getAsJsonObject("messages").getAsJsonObject(test.get("message").getAsString());
            for (var message : translations.entrySet()) {
                String name = test.get("name").getAsString() + "-" + message.getKey();
                String script = "try{Function(" + JSON.toJson(test.get("body")) + ");false}catch(e){e.message===" + JSON.toJson(message.getValue()) + "}";
                add(prototype,policies,requests,name,script);
                if (message.getKey().equals(resolved)) allowed.add(name);
            }
        }
        add(prototype,policies,requests,"always-allow","true");
        add(prototype,policies,requests,"always-deny","false");
        allowed.add("always-allow");
        JsonObject input = new JsonObject();
        input.addProperty("snapshot","policies.json");
        input.add("cases", requests);
        boolean verify = args[0].equals("verify");
        if (verify && !ExactJson.equal(snapshot,read(suite.resolve("policies.json")))) throw new AssertionError("different snapshot");
        String httpName = "http." + locale + ".json.gz";
        JsonObject reference = verify ? readGzip(suite.resolve(httpName)) : null;
        List<JsonObject> fresh = new ArrayList<>(1);
        FunctionSyntaxCacheHTTP.run(input,snapshot,output,(phase,observed) -> {
            var result = input.deepCopy();
            for (int i = 0; i < observed.size(); i++) {
                var row = observed.get(i).getAsJsonObject();
                var request = result.getAsJsonArray("cases").get(i).getAsJsonObject();
                String name = request.get("name").getAsString();
                String decision = allowed.contains(name) ? "ALLOW" : "DENY";
                if (!row.get("name").getAsString().equals(name) || !row.getAsJsonObject("json").get("decision").getAsString().equals(decision))
                    throw new AssertionError(locale + " " + phase + " " + name + " " + row);
                for (String field : List.of("status","contentType","json")) request.getAsJsonObject("expected").add(field,row.get(field));
            }
            if (reference != null && !ExactJson.equal(reference,result)) throw new AssertionError("HTTP reference drift " + locale + " " + phase);
            if (fresh.isEmpty()) fresh.add(result);
            else if (!ExactJson.equal(fresh.get(0),result)) throw new AssertionError("HTTP cache result drift " + locale);
            System.out.println("RHINO_LOCALE_HTTP " + locale + " " + phase + " " + observed.size() + " ALLOW=" + allowed.size());
        });
        if (!verify) {
            try (var stream = new GZIPOutputStream(Files.newOutputStream(output.resolve(httpName)))) {
                stream.write(JSON.toJson(fresh.get(0)).getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    private static String checkMessages(JsonObject spec) throws Exception {
        String tag = Locale.getDefault().toLanguageTag();
        String bundle = ResourceBundle.getBundle(BUNDLE,Locale.getDefault()).getLocale().toLanguageTag();
        if (!bundle.equals(spec.getAsJsonObject("bundles").get(tag).getAsString())) throw new AssertionError(tag + " bundle " + bundle);
        var engine = ScriptEngineUtil.createScriptEngine(null);
        engine.put("localeWitness",new FunctionLocaleMessages());
        if (!tag.equals(engine.eval("String(localeWitness.contextLocale())"))) throw new AssertionError("Rhino Context locale " + tag);
        String resolved = bundle.equals("und") ? "en" : bundle;
        for (var entry : spec.getAsJsonArray("bodies")) {
            var test = entry.getAsJsonObject();
            var msg = spec.getAsJsonObject("messages").getAsJsonObject(test.get("message").getAsString()).get(resolved);
            var expected = new JsonArray();
            expected.add("SyntaxError");
            expected.add(msg);
            expected.add(test.get("line"));
            String script = "(function(){try{Function(" + JSON.toJson(test.get("body")) + ");return 'null'}"
                    + "catch(e){return JSON.stringify([e.name,e.message,e.lineNumber])}})()";
            for (int i = 0; i < 2; i++) {
                var actual = JsonParser.parseString((String)engine.eval(script));
                if (!expected.equals(actual)) throw new AssertionError(tag + " " + actual + " expected " + expected);
            }
        }
        System.out.println("RHINO_BUNDLE default=" + tag + " context=" + tag + " bundle=" + bundle);
        return resolved;
    }

    private static void add(JsonObject prototype, JsonArray policies, JsonArray requests, String name, String script) {
        JsonObject p = prototype.deepCopy();
        p.addProperty("id", 95200 + policies.size());
        p.addProperty("name", name);
        p.getAsJsonObject("resources").getAsJsonObject("database").add("values",JSON.toJsonTree(List.of(name)));
        JsonObject item = p.getAsJsonArray("policyItems").get(0).getAsJsonObject();
        item.getAsJsonArray("conditions").get(0).getAsJsonObject().add("values", JSON.toJsonTree(List.of(script)));
        policies.add(p);
        JsonObject body = new JsonObject();
        body.addProperty("requestId", name);
        body.add("user", JSON.toJsonTree(Map.of("name","alice")));
        JsonObject access = new JsonObject();
        access.add("resource", JSON.toJsonTree(Map.of("name", "database:" + name)));
        access.add("permissions", JSON.toJsonTree(List.of("select")));
        body.add("access", access);
        JsonObject context = new JsonObject();
        context.addProperty("serviceName","gpdb_dev");
        context.addProperty("accessTime",1738368000000L);
        body.add("context", context);
        JsonObject request = new JsonObject();
        request.addProperty("name", name);
        request.addProperty("caller", "delegate");
        request.addProperty("path", "/authz/v1/authorize");
        request.addProperty("body", JSON.toJson(body));
        request.add("expected", new JsonObject());
        requests.add(request);
    }

    private static JsonObject read(Path path) throws IOException {
        return JsonParser.parseString(Files.readString(path)).getAsJsonObject();
    }
    private static JsonObject readGzip(Path path) throws IOException {
        try (var input = new GZIPInputStream(Files.newInputStream(path)); var reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {
            return JsonParser.parseReader(reader).getAsJsonObject();
        }
    }
}
