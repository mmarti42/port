import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

/** Record hierarchical include/exclude resource lists through the real PDP REST endpoints. */
public final class GreenplumResourceSets {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final List<String> MODES = List.of("include-list", "exclude-list", "include-pattern", "exclude-pattern");

  private static JsonObject obj(Object... fields) {
    JsonObject result = new JsonObject();
    for (int i = 0; i < fields.length; i += 2)
      result.add((String) fields[i], JSON.toJsonTree(fields[i + 1]));
    return result;
  }

  private static JsonObject resourceSet(String mode, JsonObject axis) {
    return obj("values", axis.get(mode.endsWith("-list") ? "list" : "pattern"),
        "isExcludes", mode.startsWith("exclude-"));
  }

  private static void request(JsonArray cases, String endpoint, String name, JsonObject body) {
    body.addProperty("requestId", name);
    cases.add(obj("name", name, "caller", "delegate", "path", "/authz/v1/" + endpoint,
        "body", JSON.toJson(body), "expected", new JsonObject()));
  }

  private static void requests(JsonArray cases, String db, String schema, String table, JsonObject context) {
    String name = db + "/" + schema + "/" + table + "/";
    JsonObject resource = obj("name", "table:" + db + "/" + schema + "/" + table);
    request(cases, "permissions", name + "acl", obj("context", context, "resource", resource));
    for (String[] profile : List.of(new String[]{"reader", "select"}, new String[]{"visitor", "select"},
                                    new String[]{"reader", "insert"})) {
      JsonObject user = obj("name", profile[0]);
      JsonObject access = obj("permissions", List.of(profile[1]), "resource", resource);
      request(cases, "authorize", name + profile[0] + "-" + profile[1],
          obj("context", context, "user", user, "access", access));
    }
  }

  private static void longPolicyNumbers(String mode, Path suite, Path run, JsonObject snapshot) throws Exception {
    JsonArray pairs = JsonParser.parseString(Files.readString(suite.resolve("numbers.json"))).getAsJsonArray();
    JsonArray cases = new JsonArray(), policies = new JsonArray();
    JsonObject context = obj("serviceName", snapshot.get("serviceName"), "accessTime", 1738368000000L);
    JsonObject grant = obj("users", List.of("reader"), "accesses", List.of(obj("type", "select", "isAllowed", true)));
    for (int i = 0; i < pairs.size(); i++) {
      JsonObject pair = pairs.get(i).getAsJsonObject();
      String db = pair.get("database").getAsString();
      String next = pairs.get((i + 1) % pairs.size()).getAsJsonObject().get("database").getAsString();
      policies.add(obj("id", pair.get("id").getAsLong(), "version", pair.get("version").getAsLong(),
          "name", db, "resources", obj("database", obj("values", List.of(db))), "isEnabled", true,
          "isAuditEnabled", true, "policyItems", List.of(grant)));
      JsonObject resource = obj("name", "database:" + db);
      JsonObject access = obj("resource", resource, "permissions", List.of("select"));
      JsonObject reader = obj("name", "reader");
      for (String user : List.of("reader", "visitor"))
        request(cases, "authorize", db + "/" + user, obj("user", obj("name", user), "context", context, "access", access));
      request(cases, "authorize", db + "/mixed", obj("user", reader, "context", context,
          "access", obj("resource", resource, "permissions", List.of("select", "insert"))));
      request(cases, "authorizeMulti", db + "/batch", obj("user", reader, "context", context, "accesses",
          List.of(access, obj("resource", obj("name", "database:" + next), "permissions", List.of("select")))));
      request(cases, "permissions", db + "/acl", obj("context", context, "resource", resource));
    }
    snapshot.add("policies", policies);
    GreenplumInteractionCorpus.compareOrRecord(mode, suite, run, snapshot, obj("snapshot", "policies.json", "cases", cases));
  }

  public static void main(String[] args) throws Exception {
    boolean longNumbers = args.length == 4 && args[3].equals("long-policy-numbers");
    if ((args.length != 3 && !longNumbers) || !List.of("record", "verify").contains(args[0]))
      throw new IllegalArgumentException("record|verify <greenplum-fixtures> <output-directory> [long-policy-numbers]");
    Path root = Path.of(args[1]), suite = root.resolve("resource-sets");
    JsonObject snapshot = JsonParser.parseString(Files.readString(root.resolve("object-rights-http/policies.json"))).getAsJsonObject();
    if (longNumbers) {
      longPolicyNumbers(args[0], suite.resolve(args[3]), Files.createDirectories(Path.of(args[2]).resolve(args[3])), snapshot);
      return;
    }
    JsonObject axes = JsonParser.parseString(Files.readString(suite.resolve("axes.json"))).getAsJsonObject();
    JsonObject schemas = axes.getAsJsonObject("schema"), tables = axes.getAsJsonObject("table");
    for (JsonElement element : snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources")) {
      JsonObject def = element.getAsJsonObject();
      if (List.of("schema", "table").contains(def.get("name").getAsString()))
        def.addProperty("excludesSupported", true);
    }
    JsonArray cases = new JsonArray(), policies = new JsonArray();
    snapshot.add("policies", policies);
    JsonObject context = obj("serviceName", snapshot.get("serviceName"), "accessTime", 1738368000000L);
    JsonObject reader = obj("users", List.of("reader"), "accesses", List.of(obj("type", "select", "isAllowed", true)));
    for (String schemaMode : MODES) {
      for (String tableMode : MODES) {
        String db = schemaMode + "_" + tableMode;
        JsonObject resources = obj("database", obj("values", List.of(db)), "schema", resourceSet(schemaMode, schemas),
            "table", resourceSet(tableMode, tables));
        policies.add(obj("id", 96000 + policies.size(), "version", 11, "name", db, "resources", resources,
            "isEnabled", true, "isAuditEnabled", true, "policyItems", List.of(reader)));
        for (JsonElement schema : schemas.getAsJsonArray("requests"))
          for (JsonElement table : tables.getAsJsonArray("requests"))
            requests(cases, db, schema.getAsString(), table.getAsString(), context);
      }
    }
    GreenplumInteractionCorpus.compareOrRecord(args[0], suite, Files.createDirectories(Path.of(args[2]).resolve("resource-sets")),
        snapshot, obj("snapshot", "policies.json", "cases", cases));
  }
}
