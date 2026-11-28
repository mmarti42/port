import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;

/** One independent configuration in a fresh JVM, using the tracked HTTP oracle. */
public final class ProfileReference {
    public static void main(String[] args) throws Exception {
        ObjectMapper json = new ObjectMapper();
        Path data = Path.of(args[0]);
        ObjectNode selected = null;
        for (var profile : json.readTree(data.resolve("profiles.json").toFile())) {
            if (args[1].equals(profile.path("name").asText())) selected = (ObjectNode) profile;
        }
        if (selected == null) throw new IllegalArgumentException("unknown profile " + args[1]);
        ObjectNode policies = (ObjectNode) json.readTree(data.resolve("policies.json").toFile());
        policies.set("serviceConfig", selected.get("serviceConfig"));
        ObjectNode fixture = (ObjectNode) json.readTree(data.resolve(args.length > 3 ? args[3] : "http.json").toFile());
        selected.path("options").fields().forEachRemaining(entry -> fixture.set(entry.getKey(), entry.getValue()));
        Path work = Files.createTempDirectory("string-origin-profile-");
        if (selected.path("userStore").asBoolean()) {
            ArrayNode enrichers = policies.withObject("/serviceDef").putArray("contextEnrichers");
            ObjectNode enricher = enrichers.addObject().put("name", "users")
                    .put("enricher", "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher");
            enricher.putObject("enricherOptions").put("userStoreRetrieverClassName",
                    "org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever");
            Files.copy(data.resolve("users.json"), work.resolve("users.json"));
            fixture.put("userStoreFile", "users.json");
        }
        json.writeValue(work.resolve("policies.json").toFile(), policies);
        json.writeValue(work.resolve("http.json").toFile(), fixture);
        EmbeddedHttpOracle.main(new String[] {
                work.resolve("http.json").toString(), work.resolve("policies.json").toString(), args[2]});
    }
}
