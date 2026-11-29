import com.google.gson.*;
import java.nio.file.*;
import java.util.*;
import java.util.function.IntPredicate;

/** Ordered batches built from the same 27 independently verified Greenplum grants. */
public final class GreenplumBatchGrants {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private record Grant(String name, long id, long version, String right, JsonObject granted, JsonObject missing) {}
  private record Item(Grant grant, boolean allowed) {}

  public static void main(String[] args) throws Exception {
    if (args.length != 3 || !List.of("record", "verify").contains(args[0]))
      throw new IllegalArgumentException("record|verify <greenplum-fixtures> <output-directory>");
    Path root = Path.of(args[1]), isolated = root.resolve("object-rights-http/isolated");
    Path suite = root.resolve("batch-grants"), dest = Files.createDirectories(Path.of(args[2]).resolve("batch-grants"));
    JsonObject snapshot = read(isolated.resolve("policies.json"));
    JsonArray controls = read(isolated.resolve("http.json")).getAsJsonArray("cases");
    Map<Long, JsonObject> accesses = new HashMap<>();
    JsonObject user = null, context = null;
    for (JsonElement element : controls) {
      JsonObject row = element.getAsJsonObject();
      if (!row.get("path").getAsString().equals("/authz/v1/authorize")) continue;
      JsonObject request = JsonParser.parseString(row.get("body").getAsString()).getAsJsonObject();
      JsonObject access = request.getAsJsonObject("access");
      JsonArray rights = access.getAsJsonArray("permissions");
      JsonObject result = row.getAsJsonObject("expected").getAsJsonObject("json");
      if (rights.size() != 1 || !result.get("decision").getAsString().equals("ALLOW")) continue;
      String right = rights.get(0).getAsString();
      long id = result.getAsJsonObject("permissions").getAsJsonObject(right)
          .getAsJsonObject("access").getAsJsonObject("policy").get("id").getAsLong();
      JsonObject previous = accesses.put(id, access);
      if (previous != null && !previous.equals(access)) throw new AssertionError("ambiguous grant " + id);
      if (user != null && (!user.equals(request.get("user")) || !context.equals(request.get("context"))))
        throw new AssertionError("the selected grants require different subjects or evaluation times");
      user = request.getAsJsonObject("user");
      context = request.getAsJsonObject("context");
    }
    List<Grant> grants = new ArrayList<>();
    for (JsonElement element : snapshot.getAsJsonArray("policies")) {
      JsonObject policy = element.getAsJsonObject();
      long id = policy.get("id").getAsLong();
      JsonObject granted = Objects.requireNonNull(accesses.get(id), "no independently granted control for " + id);
      JsonObject missing = granted.deepCopy();
      JsonObject resource = missing.getAsJsonObject("resource");
      resource.addProperty("name", resource.get("name").getAsString() + "_ungranted");
      grants.add(new Grant(policy.get("name").getAsString(), id, policy.get("version").getAsLong(),
          granted.getAsJsonArray("permissions").get(0).getAsString(), granted, missing));
    }
    if (grants.size() != 27 || accesses.size() != grants.size()) throw new AssertionError("isolated grants changed");
    Matrix pairs = new Matrix(user, context);
    for (Grant left : grants) for (Grant right : grants)
      for (boolean allowLeft : List.of(true, false)) for (boolean allowRight : List.of(true, false)) {
        String name = left.name + "/" + right.name + "/" + outcome(allowLeft) + "-" + outcome(allowRight);
        pairs.add(name, List.of(new Item(left, allowLeft), new Item(right, allowRight)));
      }
    pairs.check(args[0], suite, dest, snapshot, "../object-rights-http/isolated/policies.json");

    Matrix wide = new Matrix(user, context);
    for (String order : List.of("forward", "reverse")) {
      List<Grant> ordered = new ArrayList<>(grants);
      if (order.equals("reverse")) Collections.reverse(ordered);
      wide.add(order + "/all", ordered, i -> true);
      wide.add(order + "/none", ordered, i -> false);
      wide.add(order + "/even", ordered, i -> i % 2 == 0);
      wide.add(order + "/odd", ordered, i -> i % 2 != 0);
      for (int i = 0; i < ordered.size(); i++) {
        int pos = i;
        wide.add(order + "/only/" + ordered.get(i).name, ordered, j -> j == pos);
        wide.add(order + "/except/" + ordered.get(i).name, ordered, j -> j != pos);
      }
    }
    wide.check(args[0], suite.resolve("full-width"), Files.createDirectories(dest.resolve("full-width")),
        snapshot, "../../object-rights-http/isolated/policies.json");
  }

  private static final class Matrix {
    final JsonObject user, context;
    final Map<String, List<Item>> expected = new LinkedHashMap<>();
    final JsonArray cases = new JsonArray();
    Matrix(JsonObject user, JsonObject context) { this.user = user; this.context = context; }

    void add(String name, List<Grant> grants, IntPredicate allowedAt) {
      List<Item> items = new ArrayList<>(grants.size());
      for (int i = 0; i < grants.size(); i++) items.add(new Item(grants.get(i), allowedAt.test(i)));
      add(name, items);
    }

    void add(String name, List<Item> items) {
      if (expected.put(name, items) != null) throw new AssertionError(name);
      JsonObject body = new JsonObject();
      body.addProperty("requestId", name);
      body.add("user", user);
      body.add("context", context);
      JsonArray batch = new JsonArray();
      for (Item item : items) batch.add(item.allowed ? item.grant.granted : item.grant.missing);
      body.add("accesses", batch);
      JsonObject row = new JsonObject();
      row.addProperty("name", name);
      row.addProperty("caller", "delegate");
      row.addProperty("path", "/authz/v1/authorizeMulti");
      row.addProperty("body", JSON.toJson(body));
      row.add("expected", new JsonObject());
      cases.add(row);
    }

    void check(String mode, Path suite, Path output, JsonObject snapshot, String snapshotPath) throws Exception {
      JsonObject inputs = new JsonObject();
      inputs.addProperty("snapshot", snapshotPath);
      inputs.add("cases", cases);
      JsonArray actual = GreenplumInteractionCorpus.compareOrRecord(mode, suite, output, snapshot, inputs);
      for (JsonElement element : actual) {
        JsonObject row = element.getAsJsonObject();
        String name = row.get("name").getAsString();
        List<Item> items = Objects.requireNonNull(expected.remove(name), name);
        JsonObject result = row.getAsJsonObject("json");
        long allowed = items.stream().filter(Item::allowed).count();
        String decision = allowed == 0 ? "DENY" : allowed == items.size() ? "ALLOW" : "PARTIAL";
        JsonArray batch = result.getAsJsonArray("accesses");
        if (!result.get("decision").getAsString().equals(decision) || batch.size() != items.size()) throw new AssertionError(name);
        for (int i = 0; i < items.size(); i++) {
          Item item = items.get(i);
          checkItem(name + "[" + i + "]", batch.get(i).getAsJsonObject(), item.grant, item.allowed);
        }
      }
      if (!expected.isEmpty()) throw new AssertionError("missing responses: " + expected.keySet());
    }
  }

  private static String outcome(boolean allowed) { return allowed ? "ALLOW" : "DENY"; }

  private static JsonObject read(Path path) throws Exception {
    return JsonParser.parseString(Files.readString(path)).getAsJsonObject();
  }

  private static void checkItem(String name, JsonObject item, Grant grant, boolean allowed) {
    JsonObject access = item.getAsJsonObject("permissions").getAsJsonObject(grant.right).getAsJsonObject("access");
    JsonObject policy = access.getAsJsonObject("policy");
    if (!outcome(allowed).equals(item.get("decision").getAsString()) ||
        !outcome(allowed).equals(access.get("decision").getAsString()) ||
        policy.get("id").getAsLong() != (allowed ? grant.id : -1) ||
        (allowed ? !policy.has("version") || policy.get("version").getAsLong() != grant.version : policy.has("version")))
      throw new AssertionError(name + " " + grant.name + " received " + item);
  }
}
