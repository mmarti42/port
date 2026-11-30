import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

/** Replay Ranger script operations on context getters with Jackson's untyped JSON values. */
public final class ContextAttributeCorpus {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
  private static JsonObject object(Object... fields) {
    JsonObject value = new JsonObject();
    for (int i = 0; i < fields.length; i += 2)
      value.add((String) fields[i], JSON.toJsonTree(fields[i + 1]));
    return value;
  }

  private static void checkCanonicalReferences() {
    Map<Object, String> literals = Map.of(true, "true", false, "false", Double.NaN, "NaN",
        Double.POSITIVE_INFINITY, "Infinity", Double.NEGATIVE_INFINITY, "-Infinity",
        new ArrayList<>(), "[]", new LinkedHashMap<>(), "{}");
    for (var entry : literals.entrySet()) {
      if (entry.getKey().toString() != entry.getValue())
        throw new AssertionError("Expected JDK String literal for " + entry.getKey().getClass());
    }
  }

  private static JsonObject equalsConditions(JsonObject spec) {
    String getter = "ctx.getRequestContextAttribute('left')";
    JsonObject conditions = new JsonObject();
    for (String scope : List.of("direct", "local", "global")) {
      boolean direct = scope.equals("direct");
      String receiver = direct ? getter : "s";
      String declaration = direct ? "var a='al',b='ice';" : "var a='al',b='ice',s=" + getter + ";";
      for (var arg : spec.getAsJsonObject("arguments").entrySet()) {
        String operand = arg.getValue().isJsonNull() ? receiver : arg.getValue().getAsString();
        for (String op : List.of("eq", "ne")) {
          String comparison = receiver + "!=null && " + (op.equals("ne") ? "!" : "")
              + receiver + ".equals(" + operand + ")";
          String script = scope.equals("local") ? "function check(){" + declaration + " return "
              + comparison + "};check()" : declaration + " " + comparison;
          conditions.addProperty(scope + "-" + op + "-" + arg.getKey(), script);
        }
      }
    }
    spec.getAsJsonObject("controls").entrySet().forEach(e -> conditions.add(e.getKey(), e.getValue()));
    return conditions;
  }

  private static JsonObject bindingDefaults(JsonObject spec) {
    JsonObject conditions = new JsonObject();
    for (var shape : spec.getAsJsonObject("patterns").entrySet()) {
      JsonObject pattern = shape.getValue().getAsJsonObject();
      for (var input : pattern.getAsJsonObject("inputs").entrySet()) {
        for (var form : spec.getAsJsonObject("forms").entrySet()) {
          String body = form.getValue().getAsString()
              .replace("PATTERN", pattern.get("target").getAsString()).replace("VALUE", input.getValue().getAsString())
              .replace("OBSERVE", "(typeof n)+':'+String(n)");
          conditions.addProperty(shape.getKey() + "-" + input.getKey() + "-" + form.getKey(),
              "var count=0;function choose(){count++;return 3} " + body
              + " observed+'/'+count===String(ctx.getRequestContextAttribute('left'))");
        }
      }
    }
    return conditions;
  }

  public static void main(String[] args) throws Exception {
    boolean equalsSuite = args.length == 4 && args[3].equals("host-string-equals");
    boolean localMethods = args.length == 4 && args[3].equals("local-js-methods");
    boolean scriptSuite = args.length == 4 && List.of("closed-function-literals", "closed-function-values", "closed-function-objects", "closed-function-object-results", "static-function-sources", "finite-function-sources", "function-syntax-lines", "binding-rest", "binding-defaults", "array-source", "object-source", "object-source-open").contains(args[3]);
    if ((args.length != 3 && !equalsSuite && !localMethods && !scriptSuite) || !List.of("record", "verify").contains(args[0]))
      throw new IllegalArgumentException("record|verify <greenplum-fixtures> <output-directory> [host-string-equals|local-js-methods|closed-function-literals|closed-function-values|closed-function-objects|closed-function-object-results|static-function-sources|finite-function-sources|function-syntax-lines|binding-rest|binding-defaults|array-source|object-source|object-source-open]");
    checkCanonicalReferences();
    String suiteName = args.length == 4 ? args[3] : "context-attribute-values";
    Path root = Path.of(args[1]), suite = root.resolve("requestscripts").resolve(suiteName);
    Path dest = Files.createDirectories(Path.of(args[2]).resolve(suiteName));
    JsonObject policies = JsonParser.parseString(Files.readString(root.resolve("requestscripts/string-identities/policies.json"))).getAsJsonObject();
    JsonObject prototype = policies.getAsJsonArray("policies").get(0).getAsJsonObject();
    JsonObject spec = JsonParser.parseString(Files.readString(suite.resolve("inputs.json"))).getAsJsonObject();
    JsonArray selected = new JsonArray(), cases = new JsonArray();
    policies.add("policies", selected);
    var conditions = switch (suiteName) {
      case "host-string-equals" -> equalsConditions(spec);
      case "binding-defaults" -> bindingDefaults(spec);
      default -> spec.getAsJsonObject("conditions");
    };
    for (var condition : conditions.entrySet()) {
      String name = condition.getKey();
      JsonObject p = prototype.deepCopy();
      p.addProperty("name", name);
      p.addProperty("id", 94000 + selected.size());
      p.getAsJsonObject("resources").getAsJsonObject("database").add("values", JSON.toJsonTree(List.of(name)));
      p.getAsJsonArray("policyItems").get(0).getAsJsonObject().getAsJsonArray("conditions").get(0).getAsJsonObject()
          .add("values", JSON.toJsonTree(List.of(condition.getValue())));
      selected.add(p);
      for (var v : spec.getAsJsonObject("values").entrySet()) {
        String id = name + "/" + v.getKey();
        JsonObject info = new JsonObject();
        if (!v.getKey().equals("absent")) info.add("left", v.getValue());
        JsonObject body = object("requestId", id, "user", object("name", "alice", "groups", List.of("staff")),
            "access", object("resource", object("name", "database:" + name), "permissions", List.of("select")),
            "context", object("serviceName", policies.get("serviceName"), "accessTime", 1738368000000L, "additionalInfo", info));
        cases.add(object("name", id, "caller", "delegate", "path", "/authz/v1/authorize",
            "body", JSON.toJson(body), "expected", new JsonObject()));
      }
    }
    JsonObject inputs = object("snapshot", "policies.json", "cases", cases);
    JsonArray responses = GreenplumInteractionCorpus.compareOrRecord(args[0], suite, dest, policies, inputs);
    if (suiteName.equals("binding-defaults")) {
      Set<String> allowed = new HashSet<>();
      for (JsonElement response : responses) {
        var row = response.getAsJsonObject();
        if ("ALLOW".equals(row.getAsJsonObject("json").get("decision").getAsString())) {
          String name = row.get("name").getAsString().split("/", 2)[0];
          if (!allowed.add(name)) throw new AssertionError("several values matched " + name);
        }
      }
      if (responses.size() != 576 || !allowed.equals(conditions.keySet()))
        throw new AssertionError("incomplete binding defaults matrix");
    }
    if (args[0].equals("verify") && List.of("binding-defaults", "binding-rest", "array-source", "object-source", "object-source-open").contains(suiteName)) {
      Path results = Files.createDirectories(dest.resolve("cache"));
      FunctionSyntaxCacheHTTP.run(inputs, policies, results, (phase, observed) ->
          System.out.println("RANGER_SCRIPT_CACHE " + suiteName + " " + phase + " responses=" + observed.size()));
    }
  }
}
