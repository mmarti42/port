import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

/** Batch pairs from the 27 independent grants, including duplicates and both resource orders. */
public final class GreenplumBatchGrants {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private record Grant(String name, long id, long version, String right, JsonObject granted, JsonObject missing) {}
  private record Pair(Grant left, Grant right, boolean allowLeft, boolean allowRight) {}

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
    Map<String, Pair> pairs = new LinkedHashMap<>();
    JsonArray cases = new JsonArray();
    for (Grant left : grants) for (Grant right : grants)
      for (boolean allowLeft : List.of(true, false)) for (boolean allowRight : List.of(true, false)) {
        String name = left.name + "/" + right.name + "/" + outcome(allowLeft) + "-" + outcome(allowRight);
        if (pairs.put(name, new Pair(left, right, allowLeft, allowRight)) != null) throw new AssertionError(name);
        JsonObject body = new JsonObject();
        body.addProperty("requestId", name);
        body.add("user", user);
        body.add("context", context);
        JsonArray batch = new JsonArray();
        batch.add(allowLeft ? left.granted : left.missing);
        batch.add(allowRight ? right.granted : right.missing);
        body.add("accesses", batch);
        JsonObject row = new JsonObject();
        row.addProperty("name", name);
        row.addProperty("caller", "delegate");
        row.addProperty("path", "/authz/v1/authorizeMulti");
        row.addProperty("body", JSON.toJson(body));
        row.add("expected", new JsonObject());
        cases.add(row);
      }
    JsonObject inputs = new JsonObject();
    inputs.addProperty("snapshot", "../object-rights-http/isolated/policies.json");
    inputs.add("cases", cases);
    JsonArray actual = GreenplumInteractionCorpus.compareOrRecord(args[0], suite, dest, snapshot, inputs);
    for (JsonElement element : actual) {
      JsonObject row = element.getAsJsonObject();
      String name = row.get("name").getAsString();
      Pair pair = Objects.requireNonNull(pairs.remove(name), name);
      JsonObject result = row.getAsJsonObject("json");
      String decision = pair.allowLeft == pair.allowRight ? outcome(pair.allowLeft) : "PARTIAL";
      JsonArray batch = result.getAsJsonArray("accesses");
      if (!result.get("decision").getAsString().equals(decision) || batch.size() != 2) throw new AssertionError(name);
      checkItem(name, batch.get(0).getAsJsonObject(), pair.left, pair.allowLeft);
      checkItem(name, batch.get(1).getAsJsonObject(), pair.right, pair.allowRight);
    }
    if (!pairs.isEmpty()) throw new AssertionError("missing responses: " + pairs.keySet());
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
