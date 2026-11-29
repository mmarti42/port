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

  private static void add(JsonArray cases, String operation, String label, JsonObject body) {
    String name = String.format(Locale.ROOT, "ORH-%03d-%s-%s", cases.size() + 1, operation, label);
    body.addProperty("requestId", name);
    cases.add(object("name", name, "path", "/authz/v1/" + operation, "caller", "delegate",
                     "body", JSON.toJson(body), "expected", new JsonObject()));
  }

  private static JsonObject access(JsonObject resource, Collection<String> rights) {
    return object("resource", resource, "permissions", rights);
  }

  private static JsonObject project(JsonObject source) {
    Map<String, Integer> levels = new HashMap<>();
    for (JsonElement entry : source.getAsJsonObject("serviceDef").getAsJsonArray("resources")) {
      JsonObject def = entry.getAsJsonObject();
      levels.put(def.get("name").getAsString(), def.get("level").getAsInt());
    }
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
      List<String> path = new ArrayList<>(elements.keySet());
      path.sort(Comparator.comparingInt(levels::get));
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
      Family family = families.computeIfAbsent(type, k -> new Family());
      family.users.put(username, user);
      family.resources.put(leaf, resource);
      family.rights.add(right);
      add(cases, "authorize", String.join("-", type, right, username, leaf),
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
            add(cases, "authorize", type + "-all-" + subject.getKey() + "-" + target.getKey(),
                object("user", subject.getValue(), "access", access, "context", context));
          }
        }
        add(cases, "authorizeMulti", type + "-all-" + subject.getKey(),
            object("user", subject.getValue(), "accesses", accesses, "context", context));
      }
      for (var target : family.resources.entrySet()) {
        add(cases, "permissions", type + "-" + target.getKey(),
            object("resource", target.getValue(), "context", context));
      }
    }
    return object("snapshot", "policies.json", "rolesFile", "roles.json", "cases", cases);
  }

  private static JsonObject policies(JsonObject source) {
    JsonObject policies = source.deepCopy();
    for (String key : List.of("tests", "oracleOnly", "roles")) policies.remove(key);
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
    if (args.length < 3) throw new IllegalArgumentException("render|freeze|check SOURCE DIRECTORY [JAVA_OBSERVATIONS]");
    JsonObject source = read(Path.of(args[1]));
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
