import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

/** Keep the requests and nine policy IDs fixed while permuting three competing groups. */
public final class GreenplumPolicyOrder {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final List<String> GROUPS = List.of("alpha", "beta", "gamma");
  // Policy IDs and group names deliberately sort in different orders.
  private static final List<Integer> FIRST_ID = List.of(96706, 96700, 96703);
  private static JsonObject obj(Object... fields) {
    JsonObject result = new JsonObject();
    for (int i = 0; i < fields.length; i += 2) result.add((String) fields[i], JSON.toJsonTree(fields[i + 1]));
    return result;
  }

  private static JsonObject snapshot(Path root, String order) throws Exception {
    JsonObject data = JsonParser.parseString(Files.readString(root.resolve("embedded/typed-results.json"))).getAsJsonObject();
    data.addProperty("serviceName", "gpdb_dev");
    JsonArray policies = new JsonArray();
    data.add("policies", policies);
    JsonObject table = obj("database", obj("values", List.of("lab")), "schema", obj("values", List.of("public")),
        "table", obj("values", List.of("orders")));
    JsonObject column = table.deepCopy();
    column.add("column", obj("values", List.of("shared")));
    for (char groupCode : order.toCharArray()) {
      int index = groupCode - 'a';
      String group = GROUPS.get(index);
      for (int type = 0; type < 3; type++) {
        int id = FIRST_ID.get(index) + type;
        JsonObject p = obj("id", id, "version", id - 96000, "name", group + "-" + type,
            "isEnabled", true, "isAuditEnabled", true, "policyType", type, "policyPriority", 0, "resources", type == 1 ? column : table);
        JsonObject item = obj("groups", List.of(group), "accesses", List.of(obj("type", "select", "isAllowed", true)));
        String items;
        if (type == 0) {
          p.add("additionalResources", JSON.toJsonTree(List.of(column)));
          items = "policyItems";
        } else if (type == 1) {
          items = "dataMaskPolicyItems";
          item.add("dataMaskInfo", obj("dataMaskType", "CUSTOM", "valueExpr", "mask_" + group));
        } else {
          items = "rowFilterPolicyItems";
          item.add("rowFilterInfo", obj("filterExpr", "dept = '" + group + "'"));
        }
        p.add(items, JSON.toJsonTree(List.of(item)));
        policies.add(p);
      }
    }
    return data;
  }

  private static void add(JsonArray rows, String endpoint, String name, JsonObject body) {
    body.addProperty("requestId", name);
    rows.add(obj("name", name, "path", "/authz/v1/" + endpoint, "caller", "delegate", "body", JSON.toJson(body), "expected", obj()));
  }

  private static JsonObject requests() {
    JsonArray rows = new JsonArray();
    JsonObject ctx = obj("serviceName", "gpdb_dev", "accessTime", 1738368000000L);
    JsonObject table = obj("name", "table:lab/public/orders", "subResources", List.of("column:shared"));
    JsonObject column = obj("name", "column:lab/public/orders/shared");
    for (int mask = 0; mask < 8; mask++) {
      List<String> groups = new ArrayList<>();
      for (int i = 0; i < GROUPS.size(); i++) if ((mask & (1 << i)) != 0) groups.add(GROUPS.get(i));
      JsonObject user = obj("name", "actor", "groups", groups);
      for (String kind : List.of("table", "column", "mixed")) {
        JsonObject access = obj("resource", kind.equals("column") ? column : table,
            "permissions", kind.equals("mixed") ? List.of("select", "write") : List.of("select"));
        add(rows, "authorize", "groups-" + mask + "/" + kind, obj("context", ctx, "user", user, "access", access));
      }
    }
    add(rows, "permissions", "acl/table", obj("context", ctx, "resource", table));
    add(rows, "permissions", "acl/column", obj("context", ctx, "resource", column));
    return obj("snapshot", "policies.json", "cases", rows);
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 3 || !List.of("record", "verify").contains(args[0]))
      throw new IllegalArgumentException("record|verify <greenplum-fixtures> <results>");
    Path root = Path.of(args[1]);
    JsonArray reference = null;
    for (String order : List.of("abc", "acb", "bac", "bca", "cab", "cba")) {
      Path suite = root.resolve("policy-order").resolve(order);
      Path run = Files.createDirectories(Path.of(args[2]).resolve("policy-order").resolve(order));
      JsonArray observed = GreenplumInteractionCorpus.compareOrRecord(args[0], suite, run, snapshot(root, order), requests());
      JsonArray full = new JsonArray();
      for (var item : observed) {
        var row = item.getAsJsonObject();
        full.add(obj("name", row.get("name"), "status", row.get("status"), "contentType", row.get("contentType"), "json", row.get("json")));
      }
      if (full.size() != 26 || reference != null && !ExactJson.equal(reference, full))
        throw new AssertionError("policy order changed the public response for " + order);
      reference = full;
    }
  }
}
