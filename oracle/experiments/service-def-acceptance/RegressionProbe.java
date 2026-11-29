import com.google.gson.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Test-only mutations of our synthetic acceptance artifacts. No caller data. */
public final class RegressionProbe {
  private static final Gson JSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
  private static JsonObject read(Path file) throws Exception { return JsonParser.parseString(Files.readString(file)).getAsJsonObject(); }
  private static void write(Path file, JsonObject value) throws Exception { Files.writeString(file, JSON.toJson(value) + "\n"); }
  private static String sha(Path file) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
  }
  private static void replaceVersion(JsonElement value) {
    if (value.isJsonObject()) {
      JsonObject object = value.getAsJsonObject();
      if (object.has("version") && object.get("version").getAsString().equals("8103"))
        object.addProperty("version", new BigInteger("9007199254740993"));
      for (var entry : object.entrySet()) replaceVersion(entry.getValue());
    } else if (value.isJsonArray()) value.getAsJsonArray().forEach(RegressionProbe::replaceVersion);
  }
  public static void main(String[] args) throws Exception {
    Path directory = Path.of(args[1]);
    switch (args[0]) {
      case "pointer" -> {
        String run = read(directory.resolve("ACCEPTED.json")).get("run").getAsString();
        Path selected = directory.resolve(run).normalize();
        if (!selected.startsWith(directory.normalize())) throw new AssertionError("unsafe pointer");
        System.out.println(selected);
      }
      case "wrapper" -> {
        JsonObject wrapper = new JsonObject();
        wrapper.add("serviceDef", read(directory));
        wrapper.addProperty("outsideDefinition", "INNOCUOUS_SENTINEL_DO_NOT_COPY");
        JsonArray policies = new JsonArray();
        JsonObject policy = new JsonObject();
        policy.addProperty("name", "INNOCUOUS_SENTINEL_DO_NOT_COPY");
        policies.add(policy); wrapper.add("policies", policies);
        write(Path.of(args[2]), wrapper);
      }
      case "crop" -> {
        JsonObject suite = read(directory.resolve("http.json"));
        JsonArray selected = new JsonArray();
        for (var row : suite.getAsJsonArray("cases")) {
          String name = row.getAsJsonObject().get("name").getAsString();
          if (name.startsWith("USR-001-") || name.startsWith("USR-013-")) selected.add(row);
        }
        if (selected.size() != 2) throw new AssertionError("expected two grant controls");
        suite.add("cases", selected);
        write(directory.resolve("http.json"), suite);
      }
      case "big-number" -> {
        JsonObject policies = read(directory.resolve("policies.json"));
        policies.getAsJsonArray("policies").get(0).getAsJsonObject()
            .addProperty("version", new BigInteger("9007199254740992"));
        write(directory.resolve("policies.json"), policies);
        JsonObject suite = read(directory.resolve("http.json"));
        replaceVersion(suite);
        write(directory.resolve("http.json"), suite);
      }
      case "forge-reference" -> {
        JsonObject suite = read(directory.resolve("http.json"));
        replaceVersion(suite);
        write(directory.resolve("http.json"), suite);
        JsonArray rows = JsonParser.parseString(Files.readString(directory.resolve("java-observations.json"))).getAsJsonArray();
        for (var item : rows) {
          JsonObject row = item.getAsJsonObject();
          replaceVersion(row.get("json"));
          row.addProperty("rawBody", new Gson().toJson(row.get("json")));
        }
        Files.writeString(directory.resolve("java-observations.json"), JSON.toJson(rows) + "\n");
      }
      case "wrong-policy" -> {
        JsonObject source = read(directory.resolve("source.json"));
        JsonArray policies = source.getAsJsonArray("policies");
        JsonObject first = policies.get(0).getAsJsonObject(), second = policies.get(1).getAsJsonObject();
        first.addProperty("isEnabled", false);
        second.add("resources", first.get("resources").deepCopy());
        for (var type : source.getAsJsonObject("serviceDef").getAsJsonArray("accessTypes")) {
          if (type.getAsJsonObject().get("name").getAsString().equals("insert")) {
            JsonArray grants = new JsonArray(); grants.add("select");
            type.getAsJsonObject().add("impliedGrants", grants);
          }
        }
        write(directory.resolve("source.json"), source);
      }
      case "rehash" -> {
        List<String> lines = new ArrayList<>();
        for (String line : Files.readAllLines(directory.resolve("SHA256SUMS"), StandardCharsets.UTF_8)) {
          String name = line.split("  ", 2)[1];
          if (!Path.of(name).getFileName().toString().equals(name)) throw new AssertionError("unsafe manifest");
          lines.add(sha(directory.resolve(name)) + "  " + name);
        }
        Files.writeString(directory.resolve("SHA256SUMS"), String.join("\n", lines) + "\n");
      }
      case "assert-alternative" -> {
        JsonObject body = read(directory.resolve("http.json")).getAsJsonArray("cases")
            .get(0).getAsJsonObject().getAsJsonObject("expected").getAsJsonObject("json");
        JsonObject policy = body.getAsJsonObject("permissions").getAsJsonObject("select")
            .getAsJsonObject("access").getAsJsonObject("policy");
        if (!body.get("decision").getAsString().equals("ALLOW")
            || policy.get("id").getAsLong() != 8101 || policy.get("version").getAsLong() != 8104)
          throw new AssertionError("genuine alternate grant was not observed: " + body);
        System.out.println("ACTUAL_JAVA_ALTERNATE_GRANT 8101/8104 ALLOW");
      }
      default -> throw new IllegalArgumentException("unknown probe " + args[0]);
    }
  }
}
