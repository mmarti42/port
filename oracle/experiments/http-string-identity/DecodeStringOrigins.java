import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.deser.std.StringDeserializer;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import org.apache.ranger.authz.model.RangerAuthzRequest;

/** Observes the actual decoder classes and their Java object references. */
public final class DecodeStringOrigins {
    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        ObjectNode result = mapper.createObjectNode();
        result.put("java", System.getProperty("java.runtime.version"));
        result.put("jacksonDatabind", ObjectMapper.class.getPackage().getImplementationVersion());
        result.put("jacksonCore", JsonParser.class.getPackage().getImplementationVersion());
        ArrayNode libraries = result.putArray("libraries");
        for (Class<?> type : List.of(ObjectMapper.class, JsonParser.class, StringDeserializer.class)) {
            Path path = Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
            String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
            libraries.addObject().put("class", type.getName()).put("file", path.toString()).put("sha256", hash);
        }
        ArrayNode scalars = result.putArray("scalars");
        for (String source : List.of("true", "false", "1", "0", "\"\"", "\"a\"", "\"true\"", "\"tr\\u0075e\"")) {
            String first = mapper.readValue(source.getBytes(java.nio.charset.StandardCharsets.UTF_8), String.class);
            String second = mapper.readValue(source.getBytes(java.nio.charset.StandardCharsets.UTF_8), String.class);
            try (JsonParser parser = mapper.getFactory().createParser(source.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
                parser.nextToken();
                scalars.addObject().put("json", source).put("value", first)
                        .put("sameAcrossParses", first == second)
                        .put("canonicalTrue", first == "true")
                        .put("canonicalFalse", first == "false")
                        .put("canonicalEmpty", first == "")
                        .put("parser", parser.getClass().getName());
            }
        }
        ArrayNode requests = result.putArray("requests");
        for (var row : mapper.readTree(Path.of(args[0]).toFile()).path("cases")) {
            if (!row.path("path").asText().endsWith("/authorize")) continue;
            RangerAuthzRequest request = mapper.readValue(row.path("body").asText().getBytes(java.nio.charset.StandardCharsets.UTF_8), RangerAuthzRequest.class);
            String user = request.getUser().getName();
            String action = request.getAccess().getAction();
            requests.addObject().put("name", row.path("name").asText()).put("user", user)
                    .put("action", action).put("sameReferenceBeforePlugin", user == action)
                    .put("userCanonicalTrue", user == "true").put("actionCanonicalTrue", action == "true")
                    .put("actionCanonicalEmpty", action == "");
        }
        mapper.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[1]).toFile(), result);
        System.out.println("DECODED_STRING_ORIGINS " + requests.size());
    }
}
