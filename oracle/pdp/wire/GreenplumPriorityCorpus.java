import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

/** Cross two policy priorities, exceptions on both sides, and deny-all-else.
 * Each table gets its own policies, so a trace identifies one combination. */
public final class GreenplumPriorityCorpus {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final List<Boolean> BOOLEAN = List.of(false, true);

  private static JsonObject object(Object... fields) {
    JsonObject result = new JsonObject();
    for (int i = 0; i < fields.length; i += 2)
      result.add((String) fields[i], JSON.toJsonTree(fields[i + 1]));
    return result;
  }

  private static JsonObject item(String group, String right) {
    return object("groups", List.of(group), "accesses", List.of(object("type", right, "isAllowed", true)));
  }

  private static JsonObject policy(int id, String name, JsonObject resources, boolean high) {
    return object("id", id, "version", id + 30, "name", name, "isEnabled", true,
        "isAuditEnabled", true, "policyPriority", high ? 1 : 0, "resources", resources);
  }

  private static void request(JsonArray cases, String endpoint, String label, JsonObject body) {
    String id = endpoint + "/" + label;
    body.addProperty("requestId", id);
    cases.add(object("name", id, "caller", "delegate", "path", "/authz/v1/" + endpoint,
        "body", JSON.toJson(body), "expected", new JsonObject()));
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 3 || !List.of("record", "verify").contains(args[0]))
      throw new IllegalArgumentException("record|verify <greenplum-fixtures> <output-directory>");
    Path root = Path.of(args[1]), suite = root.resolve("priority-exceptions");
    Path run = Files.createDirectories(Path.of(args[2]).resolve("priority-exceptions"));
    JsonObject snapshot = JsonParser.parseString(Files.readString(root.resolve("object-rights-http/policies.json")))
        .getAsJsonObject();
    JsonObject subjects = JsonParser.parseString(Files.readString(suite.resolve("subjects.json"))).getAsJsonObject();
    JsonObject context = object("serviceName", snapshot.get("serviceName"), "accessTime", 1738368000000L);
    JsonArray cases = new JsonArray(), policies = new JsonArray();
    snapshot.add("policies", policies);
    for (boolean highAllow : BOOLEAN)
      for (boolean highDeny : BOOLEAN)
        for (boolean allowException : BOOLEAN)
          for (boolean denyException : BOOLEAN)
            for (boolean denyAllElse : BOOLEAN) {
              addCombination(policies, cases, subjects, context,
                  highAllow, highDeny, allowException, denyException, denyAllElse);
            }
    GreenplumInteractionCorpus.compareOrRecord(args[0], suite, run, snapshot,
        object("snapshot", "policies.json", "cases", cases));
  }

  private static void addCombination(JsonArray policies, JsonArray cases, JsonObject subjects, JsonObject context,
      boolean highAllow, boolean highDeny, boolean allowException, boolean denyException, boolean denyAllElse) {
    String table = String.join("_", highAllow ? "highallow" : "allow", highDeny ? "highdeny" : "deny",
        allowException ? "aex" : "noaex", denyException ? "dex" : "nodex", denyAllElse ? "all" : "items");
    int id = 92000 + policies.size();
    JsonObject resources = object("database", object("values", List.of("warehouse")),
        "schema", object("values", List.of("sales")), "table", object("values", List.of(table)));
    JsonObject allow = policy(id, "read-" + table, resources, highAllow);
    allow.add("policyItems", JSON.toJsonTree(List.of(item("readers", "select"))));
    if (allowException) allow.add("allowExceptions", JSON.toJsonTree(List.of(item("excepted", "select"))));
    JsonObject deny = policy(id + 1, "restrict-" + table, resources, highDeny);
    deny.add("denyPolicyItems", JSON.toJsonTree(List.of(item("restricted", "select"))));
    if (denyException) deny.add("denyExceptions", JSON.toJsonTree(List.of(item("excepted", "select"))));
    deny.addProperty("isDenyAllElse", denyAllElse);
    JsonObject fallback = policy(id + 2, "fallback-" + table, resources, false);
    fallback.add("policyItems", JSON.toJsonTree(List.of(item("backup", "select"), item("writers", "insert"))));
    policies.add(allow);
    policies.add(deny);
    policies.add(fallback);
    JsonObject resource = object("name", "table:warehouse/sales/" + table);
    request(cases, "permissions", table, object("context", context, "resource", resource));
    for (var subject : subjects.entrySet()) {
      JsonObject user = object("name", subject.getKey(), "groups", subject.getValue());
      for (var rights : List.of(List.of("select"), List.of("select", "insert"))) {
        request(cases, "authorize", table + "/" + subject.getKey() + "/" + String.join("+", rights),
            object("context", context, "user", user, "access", object("resource", resource, "permissions", rights)));
      }
    }
  }
}
