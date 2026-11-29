package org.apache.ranger.plugin.policyengine;

import com.google.gson.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Project the existing object-rights fixture onto the public JSON API.
 * Responses are supplied exclusively by EmbeddedHttpOracle over Jersey HTTP. */
public final class ObjectRightsHttpCorpus {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final Gson PRETTY = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();

  private static JsonObject object(Object... fields) {
    JsonObject value = new JsonObject();
    for (int i = 0; i < fields.length; i += 2) {
      value.add((String) fields[i], JSON.toJsonTree(fields[i + 1]));
    }
    return value;
  }

  private static JsonObject read(Path path) throws Exception {
    return JsonParser.parseString(Files.readString(path)).getAsJsonObject();
  }

  // GeneratedCorpus uses Map.of in its snapshot. Its iteration order can vary
  // across JVM launches. Canonicalize object members while retaining array order.
  private static JsonElement canonical(JsonElement value) {
    if (value.isJsonObject()) {
      JsonObject out = new JsonObject();
      JsonObject source = value.getAsJsonObject();
      for (String key : new TreeSet<>(source.keySet())) out.add(key, canonical(source.get(key)));
      return out;
    }
    if (value.isJsonArray()) {
      JsonArray out = new JsonArray();
      value.getAsJsonArray().forEach(v -> out.add(canonical(v)));
      return out;
    }
    return value;
  }

  private record Family(Map<String, JsonObject> users, Map<String, JsonObject> resources,
                        Set<String> rights) {
    Family() { this(new LinkedHashMap<>(), new LinkedHashMap<>(), new LinkedHashSet<>()); }
  }

  private static void add(JsonArray cases, String prefix, String operation, String label, JsonObject body) {
    String name = String.format(Locale.ROOT, "%s-%03d-%s-%s", prefix, cases.size() + 1, operation, label);
    body.addProperty("requestId", name);
    cases.add(object("name", name, "path", "/authz/v1/" + operation, "caller", "delegate",
                     "body", JSON.toJson(body), "expected", new JsonObject()));
  }

  private static JsonObject access(JsonObject resource, Collection<String> rights) {
    return object("resource", resource, "permissions", rights);
  }

  private static Map<String, Integer> levels(JsonObject source) {
    Map<String, Integer> levels = new HashMap<>();
    for (JsonElement entry : source.getAsJsonObject("serviceDef").getAsJsonArray("resources")) {
      JsonObject def = entry.getAsJsonObject();
      levels.put(def.get("name").getAsString(), def.get("level").getAsInt());
    }
    return levels;
  }

  private static List<String> path(JsonObject elements, Map<String, Integer> levels) {
    var path = new ArrayList<>(elements.keySet());
    path.sort(Comparator.comparingInt(levels::get));
    return path;
  }

  /** Expand GeneratedCorpus inputs into one explicit grant per resource while
   * preserving its subjects, context, resource parents and permitted operations. */
  private static JsonObject isolated(JsonObject source, boolean implied) {
    JsonObject result = source.deepCopy();
    JsonArray policies = new JsonArray(), tests = new JsonArray();
    Map<String, Integer> levels = levels(source);
    List<String> example = List.of("example_manage", "example_read", "example_other");
    if (implied) {
      JsonArray types = new JsonArray();
      for (String name : example) {
        JsonObject def = object("name", name, "itemId", types.size() + 1);
        if (types.isEmpty()) def.add("impliedGrants", JSON.toJsonTree(List.of(example.get(1))));
        types.add(def);
      }
      result.getAsJsonObject("serviceDef").add("accessTypes", types);
    }
    for (JsonElement entry : source.getAsJsonArray("policies")) {
      JsonObject base = entry.getAsJsonObject(), resources = base.getAsJsonObject("resources");
      var keys = path(resources, levels);
      String type = keys.get(keys.size() - 1);
      if (implied && !type.equals("table")) continue;
      String originalLeaf = resources.getAsJsonObject(type).getAsJsonArray("values").get(0).getAsString();
      var originalRights = new ArrayList<String>();
      var item = base.getAsJsonArray("policyItems").get(0).getAsJsonObject();
      for (var access : item.getAsJsonArray("accesses")) {
        originalRights.add(access.getAsJsonObject().get("type").getAsString());
      }
      // A single original right supplies both users and both resource paths.
      var seeds = new ArrayList<JsonObject>();
      for (var row : source.getAsJsonArray("tests")) {
        var req = row.getAsJsonObject().getAsJsonObject("request");
        var elements = req.getAsJsonObject("resource").getAsJsonObject("elements");
        if (elements.keySet().equals(resources.keySet()) && req.get("accessType").getAsString().equals(originalRights.get(0))) {
          seeds.add(req);
        }
      }
      List<String> tested = implied ? example : originalRights;
      List<String> grants = implied ? example.subList(0, 2) : originalRights;
      for (int grantIndex = 0; grantIndex < grants.size(); grantIndex++) {
        String grant = grants.get(grantIndex);
        String group = type + "-grant-" + grant;
        String allowed = "only_" + type + "_" + grant, neighbour = "adjacent_" + type + "_" + grant;
        if (!implied && grants.size() > 1) {
          // The sibling has its own policy. Crossing this resource boundary
          // changes both the allowed permission and the winning policy ID.
          neighbour = "only_" + type + "_" + grants.get((grantIndex + 1) % grants.size());
        }
        int id = (implied ? 7400 : 7300) + policies.size();
        var policy = base.deepCopy();
        policy.addProperty("id", id);
        policy.addProperty("version", id + 3);
        policy.addProperty("name", group);
        policy.getAsJsonObject("resources").getAsJsonObject(type).add("values", JSON.toJsonTree(List.of(allowed)));
        policy.getAsJsonArray("policyItems").get(0).getAsJsonObject().add("accesses", JSON.toJsonTree(List.of(object("type", grant))));
        policies.add(policy);
        for (String right : tested) {
          for (var seed : seeds) {
            var req = seed.deepCopy();
            var elements = req.getAsJsonObject("resource").getAsJsonObject("elements");
            elements.addProperty(type, elements.get(type).getAsString().equals(originalLeaf) ? allowed : neighbour);
            req.addProperty("accessType", right);
            tests.add(object("request", req, "caseGroup", group));
          }
        }
      }
    }
    result.add("policies", policies);
    result.add("tests", tests);
    result.addProperty("casePrefix", implied ? "IGR" : "SGR");
    return result;
  }

  private static JsonObject project(JsonObject source) {
    Map<String, Integer> levels = levels(source);
    String prefix = source.has("casePrefix") ? source.get("casePrefix").getAsString() : "ORH";
    Map<String, Family> families = new LinkedHashMap<>();
    JsonArray cases = new JsonArray();
    JsonObject context = null;
    for (JsonElement entry : source.getAsJsonArray("tests")) {
      JsonObject req = entry.getAsJsonObject().getAsJsonObject("request");
      if (!"SELF".equals(req.get("resourceMatchingScope").getAsString())) {
        throw new AssertionError("object-rights inputs require SELF scope");
      }
      JsonObject r = req.getAsJsonObject("resource");
      JsonObject elements = r.getAsJsonObject("elements");
      List<String> path = path(elements, levels);
      String type = path.get(path.size() - 1);
      String leaf = elements.get(type).getAsString();
      String rrn = type + ":" + String.join("/", path.stream().map(k -> elements.get(k).getAsString()).toList());
      JsonObject resource = object("name", rrn, "attributes", object("OWNER", r.get("ownerUser")));
      String username = req.get("user").getAsString(), right = req.get("accessType").getAsString();
      JsonObject user = object("name", username, "groups", req.get("userGroups"));
      JsonObject nextContext = object("serviceName", source.get("serviceName"), "accessTime",
                                      Instant.parse(req.get("accessTime").getAsString()).toEpochMilli());
      if (context != null && !context.equals(nextContext)) {
        throw new AssertionError("batched object-rights inputs must share a request context");
      }
      context = nextContext;
      String group = entry.getAsJsonObject().has("caseGroup") ? entry.getAsJsonObject().get("caseGroup").getAsString() : type;
      Family family = families.computeIfAbsent(group, k -> new Family());
      family.users.put(username, user);
      family.resources.put(leaf, resource);
      family.rights.add(right);
      add(cases, prefix, "authorize", String.join("-", group, right, username, leaf),
          object("user", user, "access", access(resource, List.of(right)), "context", context));
    }
    for (var item : families.entrySet()) {
      Family family = item.getValue();
      String type = item.getKey();
      for (var subject : family.users.entrySet()) {
        JsonArray accesses = new JsonArray();
        for (var target : family.resources.entrySet()) {
          JsonObject access = access(target.getValue(), family.rights);
          accesses.add(access);
          if (family.rights.size() > 1) {
            add(cases, prefix, "authorize", type + "-all-" + subject.getKey() + "-" + target.getKey(),
                object("user", subject.getValue(), "access", access, "context", context));
          }
        }
        add(cases, prefix, "authorizeMulti", type + "-all-" + subject.getKey(),
            object("user", subject.getValue(), "accesses", accesses, "context", context));
      }
      for (var target : family.resources.entrySet()) {
        add(cases, prefix, "permissions", type + "-" + target.getKey(),
            object("resource", target.getValue(), "context", context));
      }
    }
    return object("snapshot", "policies.json", "rolesFile", "roles.json", "cases", cases);
  }

  private static JsonObject policies(JsonObject source) {
    JsonObject policies = source.deepCopy();
    for (String key : List.of("tests", "oracleOnly", "roles", "casePrefix")) policies.remove(key);
    return policies;
  }

  // One line per case, retaining the complete expected response, makes a single
  // case diff or a replay by numbered ID practical.
  private static void writeSuite(Path path, JsonObject suite) throws Exception {
    var rows = new ArrayList<String>();
    for (var row : suite.getAsJsonArray("cases")) rows.add("    " + JSON.toJson(row));
    Files.writeString(path, "{\n  \"snapshot\": \"policies.json\",\n  \"rolesFile\": \"roles.json\",\n  \"cases\": [\n"
        + String.join(",\n", rows) + "\n  ]\n}\n");
  }

  static void verify(JsonObject source, Path dir) throws Exception {
    if (!policies(source).equals(read(dir.resolve("policies.json")))
        || !source.get("roles").equals(read(dir.resolve("roles.json")))) {
      throw new AssertionError("object-rights-http snapshot differs from GeneratedCorpus");
    }
    JsonObject stored = read(dir.resolve("http.json"));
    for (var entry : stored.getAsJsonArray("cases")) {
      JsonObject row = entry.getAsJsonObject(), expected = row.getAsJsonObject("expected");
      if (!expected.keySet().equals(Set.of("status", "contentType", "json"))
          || expected.get("status").getAsInt() != 200 || !expected.get("json").isJsonObject()) {
        throw new AssertionError("incomplete Java response for " + row.get("name"));
      }
      row.add("expected", new JsonObject());
    }
    if (!stored.equals(project(source))) {
      throw new AssertionError("object-rights-http inputs differ from GeneratedCorpus");
    }
  }

  public static void main(String[] args) throws Exception {
    if (args.length < 3) throw new IllegalArgumentException("render|freeze|check SOURCE DIRECTORY [JAVA_OBSERVATIONS] [isolated|implied]");
    JsonObject source = read(Path.of(args[1]));
    int profileArg = "freeze".equals(args[0]) ? 4 : 3;
    if (args.length > profileArg) {
      source = switch (args[profileArg]) {
        case "isolated" -> isolated(source, false);
        case "implied" -> isolated(source, true);
        default -> throw new IllegalArgumentException("unknown profile: " + args[profileArg]);
      };
    }
    Path dir = Path.of(args[2]);
    if ("check".equals(args[0])) { verify(source, dir); return; }
    JsonObject suite = project(source);
    if ("render".equals(args[0])) {
      Files.createDirectories(dir);
      Files.writeString(dir.resolve("policies.json"), PRETTY.toJson(canonical(policies(source))) + "\n");
      Files.writeString(dir.resolve("roles.json"), PRETTY.toJson(canonical(source.get("roles"))) + "\n");
    } else if ("freeze".equals(args[0])) {
      JsonArray observations = JsonParser.parseString(Files.readString(Path.of(args[3]))).getAsJsonArray();
      JsonArray rows = suite.getAsJsonArray("cases");
      if (rows.size() != observations.size()) throw new AssertionError("observation count");
      for (int i = 0; i < rows.size(); i++) {
        JsonObject row = rows.get(i).getAsJsonObject(), observed = observations.get(i).getAsJsonObject();
        if (!row.get("name").equals(observed.get("name"))) throw new AssertionError(row.get("name"));
        row.add("expected", object("status", observed.get("status"), "contentType", observed.get("contentType"),
                                  "json", canonical(observed.getAsJsonObject("json"))));
      }
    } else {
      throw new IllegalArgumentException("unknown command " + args[0]);
    }
    writeSuite(dir.resolve("http.json"), suite);
    if ("freeze".equals(args[0])) verify(source, dir);
  }
}
