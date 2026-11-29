import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/** Generate the interaction matrix independently of both engines' decisions. */
public final class GreenplumInteractionCorpus {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final String[] DOCUMENTS = {"tags.json", "roles.json", "users.json"};

  private static JsonObject read(Path file) throws IOException {
    return JsonParser.parseString(Files.readString(file)).getAsJsonObject();
  }

  private static JsonObject object(Object... entries) {
    JsonObject ret = new JsonObject();
    for (int i = 0; i < entries.length; i += 2)
      ret.add((String) entries[i], JSON.toJsonTree(entries[i + 1]));
    return ret;
  }

  private static JsonObject snapshot(Path root, Path suite) throws IOException {
    JsonObject base = read(root.resolve("base-plugin/policies.json"));
    JsonObject typed = read(root.resolve("embedded/typed-results.json")).getAsJsonObject("serviceDef");
    JsonObject service = base.getAsJsonObject("serviceDef");
    for (String field : List.of("resources", "dataMaskDef", "rowFilterDef"))
      service.add(field, typed.get(field));
    JsonObject overlay = read(suite.resolve("overlay.json"));
    base.getAsJsonArray("policies").addAll(overlay.getAsJsonArray("default"));
    base.getAsJsonObject("securityZones").getAsJsonObject("sales")
        .getAsJsonArray("policies").addAll(overlay.getAsJsonArray("sales"));
    return base;
  }

  private static final class Matrix {
    final JsonArray cases = new JsonArray();
    final Set<String> ids = new HashSet<>();
    final JsonObject axes;
    Matrix(JsonObject axes) { this.axes = axes; }

    void add(String endpoint, String id, JsonObject body) {
      id = endpoint + "/" + id;
      if (!ids.add(id)) throw new IllegalArgumentException("Duplicate case " + id);
      body.addProperty("requestId", id);
      cases.add(object("name", id, "caller", "delegate", "path", "/authz/v1/" + endpoint,
          "body", JSON.toJson(body), "expected", new JsonObject()));
    }

    JsonObject resource(JsonArray row) {
      JsonObject resource = object("name", row.get(1));
      if (row.size() == 3) resource.add("subResources", row.get(2));
      return resource;
    }

    void grantRequests(String id, JsonObject subject, JsonObject resource, long at) {
      JsonObject context = object("serviceName", "gpdb_dev", "accessTime", at);
      for (JsonElement entry : axes.getAsJsonArray("rights")) {
        JsonArray rights = entry.getAsJsonArray();
        List<String> labels = new ArrayList<>();
        rights.forEach(r -> labels.add(r.getAsString()));
        String label = id + "/" + String.join("+", labels);
        JsonObject access = object("resource", resource, "permissions", rights);
        add("authorize", label, object("context", context, "user", subject, "access", access));
        JsonObject control = object("resource", object("name", axes.get("batchControl")),
            "permissions", List.of("select"));
        add("authorizeMulti", label, object("context", context, "user", subject,
            "accesses", List.of(access, control)));
      }
    }

    JsonObject build() {
      JsonObject times = axes.getAsJsonObject("time");
      for (JsonElement entry : axes.getAsJsonArray("resources")) {
        JsonArray row = entry.getAsJsonArray();
        String resourceID = row.get(0).getAsString();
        JsonObject resource = resource(row);
        boolean timed = axes.getAsJsonArray("timedResources").contains(row.get(0));
        add("permissions", resourceID, object("resource", resource,
            "context", object("serviceName", "gpdb_dev", "accessTime", times.get("inside"))));
        for (JsonElement user : axes.getAsJsonArray("subjects")) {
          JsonObject subject = user.getAsJsonObject();
          String name = subject.get("name").getAsString();
          String profile = name;
          if (subject.has("groups"))
            for (JsonElement group : subject.getAsJsonArray("groups")) profile += "+" + group.getAsString();
          for (var time : times.entrySet()) {
            if (!time.getKey().equals("inside") &&
                !(timed && axes.getAsJsonArray("timedSubjects").contains(subject.get("name")))) continue;
            grantRequests(resourceID + "/" + profile + "/" + time.getKey(), subject,
                resource, time.getValue().getAsLong());
          }
        }
      }
      return object("snapshot", "policies.json", "tagsFile", "../base-plugin/tags.json",
          "rolesFile", "../base-plugin/roles.json", "userStoreFile", "../base-plugin/users.json",
          "cases", cases);
    }
  }

  private static JsonObject frozen(Path path) throws IOException {
    try (var gzip = new GZIPInputStream(Files.newInputStream(path));
         var reader = new InputStreamReader(gzip, StandardCharsets.UTF_8)) {
      return JsonParser.parseReader(reader).getAsJsonObject();
    }
  }

  // These named cases must still exercise the declared decisions and policy types
  // when a maintainer intentionally refreshes the reference from another build.
  private static void checkWitnesses(JsonArray results, JsonObject witnesses) {
    Map<String, JsonObject> responses = new HashMap<>();
    for (JsonElement result : results) {
      JsonObject row = result.getAsJsonObject();
      responses.put(row.get("name").getAsString(), row.getAsJsonObject("json"));
    }
    for (var c : witnesses.entrySet()) {
      for (var field : c.getValue().getAsJsonObject().entrySet()) {
        JsonElement actual = responses.get(c.getKey());
        for (String key : field.getKey().split("\\."))
          actual = actual != null && actual.isJsonObject() ? actual.getAsJsonObject().get(key) : null;
        if (!ExactJson.equal(field.getValue(), actual))
          throw new AssertionError(c.getKey() + " " + field.getKey() + ": " + actual + " expected " + field.getValue());
      }
    }
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 3 || !List.of("record", "verify").contains(args[0]))
      throw new IllegalArgumentException("record|verify <greenplum-fixtures> <output-directory>");
    Path root = Path.of(args[1]), suite = root.resolve("acceptance-interactions");
    Path work = Path.of(args[2]);
    Path run = work.resolve("acceptance-interactions");
    Files.createDirectories(run);
    Files.createDirectories(work.resolve("base-plugin"));
    for (String doc : DOCUMENTS)
      Files.copy(root.resolve("base-plugin").resolve(doc), work.resolve("base-plugin").resolve(doc),
          StandardCopyOption.REPLACE_EXISTING);
    compareOrRecord(args[0], suite, run, snapshot(root, suite), new Matrix(read(suite.resolve("axes.json"))).build());
  }

  static JsonArray compareOrRecord(String mode, Path suite, Path run, JsonObject policies, JsonObject inputs)
      throws Exception {
    boolean record = mode.equals("record");
    Path policyFile = run.resolve("policies.json");
    Files.writeString(policyFile, JSON.toJson(policies));
    Path fixture = run.resolve("http.json"), log = run.resolve("java.json");
    Path golden = suite.resolve("http.json.gz");
    if (!record) {
      JsonObject reference = frozen(golden);
      JsonArray rows = reference.getAsJsonArray("cases");
      JsonArray fresh = inputs.getAsJsonArray("cases");
      if (rows.size() != fresh.size()) throw new AssertionError("Case count changed");
      for (int i = 0; i < rows.size(); i++)
        fresh.get(i).getAsJsonObject().add("expected", rows.get(i).getAsJsonObject().get("expected"));
      if (!ExactJson.equal(inputs, reference) || !ExactJson.equal(policies, read(suite.resolve(inputs.get("snapshot").getAsString()))))
        throw new AssertionError("Generated inputs differ from the frozen corpus");
    }
    Files.writeString(fixture, JSON.toJson(inputs));
    EmbeddedHttpOracle.main(new String[]{fixture.toString(), policyFile.toString(), log.toString()});
    JsonArray observed = JsonParser.parseString(Files.readString(log)).getAsJsonArray();
    checkWitnesses(observed, read(suite.resolve("witnesses.json")));
    if (record) {
      JsonArray cases = inputs.getAsJsonArray("cases");
      if (observed.size() != cases.size()) throw new AssertionError("Incomplete Java run");
      for (int i = 0; i < cases.size(); i++) {
        JsonObject result = observed.get(i).getAsJsonObject(), test = cases.get(i).getAsJsonObject();
        if (!test.get("name").equals(result.get("name")) || result.get("status").getAsInt() != 200
            || !result.has("json")) throw new AssertionError("Unexpected Java response: " + result);
        test.add("expected", object("status", result.get("status"), "contentType", result.get("contentType"),
            "json", result.get("json")));
      }
      Files.writeString(run.resolve("http.json"), JSON.toJson(inputs));
      try (var gzip = new GZIPOutputStream(Files.newOutputStream(run.resolve("http.json.gz")))) {
        gzip.write(JSON.toJson(inputs).getBytes(StandardCharsets.UTF_8));
      }
    }
    System.out.println("GP6_HTTP_MATRIX " + suite.getFileName() + " " + mode + " cases=" + inputs.getAsJsonArray("cases").size());
    return observed;
  }
}
