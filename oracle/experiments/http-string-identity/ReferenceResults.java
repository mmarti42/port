import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Verify the Java observations against the original frozen corpus. */
public final class ReferenceResults {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);

    private static String hash(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static ArrayNode responses(Path file, boolean checkContentType) throws Exception {
        ArrayNode result = JSON.createArrayNode();
        for (JsonNode row : JSON.readTree(file.toFile())) {
            if (checkContentType && !"application/json".equals(row.required("contentType").asText()))
                throw new AssertionError(file + ": " + row.required("name"));
            ObjectNode observation = result.addObject();
            observation.set("name", row.required("name"));
            observation.set("status", row.required("status"));
            observation.set("json", JSON.valueToTree(JSON.convertValue(row.required("json"), Object.class)));
        }
        return result;
    }

    private static void verifyDigest(Path file, JsonNode expected, String digestKey) throws Exception {
        ArrayNode observations = responses(file, false);
        // The pinned JSON digests use sorted keys in the response body and HTML escaping.
        String text = JSON.writeValueAsString(observations)
                .replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
                .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029");
        if (observations.size() != expected.required("cases").asInt()
                || !hash(text.getBytes(StandardCharsets.UTF_8)).equals(expected.required(digestKey).asText()))
            throw new AssertionError("Java response count or digest changed: " + file);
    }

    public static void main(String[] args) throws Exception {
        Path data = Path.of(args[1]);
        Path results = Path.of(args[2]);
        if (args[0].equals("lifecycle")) {
            for (String mode : List.of("false", "true")) {
                ArrayNode actual = responses(results.resolve("lifecycle-" + mode + "/java.json"), true);
                if (actual.size() != 56 || !actual.equals(JSON.readTree(data.resolve("java-lifecycle-" + mode + ".json").toFile())))
                    throw new AssertionError("Java lifecycle responses changed: " + mode);
            }
            return;
        }
        if (!args[0].equals("profiles")) throw new IllegalArgumentException(args[0]);
        JsonNode expected = JSON.readTree(data.resolve("expected.json").toFile());
        var files = expected.required("artifacts").fields();
        while (files.hasNext()) {
            var file = files.next();
            if (!hash(Files.readAllBytes(data.resolve(file.getKey()))).equals(file.getValue().asText()))
                throw new AssertionError("Fixture changed: " + file.getKey());
        }
        for (JsonNode profile : expected.required("profiles"))
            verifyDigest(results.resolve("java-" + profile.required("name").asText() + ".json"), profile, "javaDigest");
        verifyDigest(results.resolve("java-dto-corners.json"), expected.required("dtoCorners"), "digest");
        JsonNode decoder = JSON.readTree(results.resolve("decoder-origins.json").toFile());
        JsonNode jackson = expected.required("jackson");
        for (String key : List.of("jacksonCore", "jacksonDatabind"))
            if (!decoder.required(key).equals(jackson.required("version"))) throw new AssertionError(key);
        if (decoder.required("libraries").size() != 3) throw new AssertionError("Jackson fingerprints");
        for (JsonNode jar : decoder.required("libraries")) {
            String key = jar.required("class").asText().equals("com.fasterxml.jackson.core.JsonParser") ? "coreSHA256" : "databindSHA256";
            if (!jar.required("sha256").equals(jackson.required(key))) throw new AssertionError(jar);
        }
        for (var entry : Map.of("true", "canonicalTrue", "false", "canonicalFalse").entrySet()) {
            boolean matched = false;
            for (JsonNode scalar : decoder.required("scalars"))
                if (entry.getKey().equals(scalar.required("json").asText()))
                    matched = scalar.required("sameAcrossParses").asBoolean() && scalar.required(entry.getValue()).asBoolean();
            if (!matched) throw new AssertionError("Jackson Boolean identity: " + entry.getKey());
        }
    }
}
