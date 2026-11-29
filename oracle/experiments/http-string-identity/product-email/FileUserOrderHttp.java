import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

/** Uses the real embedded HTTP authorizer for fresh file loading and for a
 * restart after removing the source file. The existing helper closes and
 * reopens the authorizer and records the actual on-disk UserStore. */
public final class FileUserOrderHttp {
    private static final ObjectMapper JSON = new ObjectMapper();

    public static void main(String[] args) throws Exception {
        Path fixtures = Path.of(args[0]), output = Path.of(args[1]);
        var suite = JSON.readTree(fixtures.resolve("cases.json").toFile());
        var observed = JSON.createArrayNode();
        for (var profile : suite.get("profiles")) {
            for (boolean restore : new boolean[]{false, true}) {
                Path work = Files.createTempDirectory("ranger-file-identity");
                Path file = work.resolve("users.properties");
                Files.writeString(file,profile.get("properties").asText(),StandardCharsets.ISO_8859_1);
                EmailSourceProfiles.propertiesFile = file;
                Files.writeString(work.resolve("policies.json"), Files.readString(fixtures.resolve("policies.json")).replace("{FILE}",file.toString()));
                var fixture = JSON.createObjectNode().put("mode","multi-file").put("convertEmailToUsername",true).put("restoreFromCache",restore);
                var tests = (ArrayNode)suite.get("cases").deepCopy();
                for (var request : tests) ((ObjectNode)request).putObject("expected");
                fixture.set("cases",tests);
                JSON.writeValue(work.resolve("http.json").toFile(), fixture);
                EmailSourceHttpOracle.main(new String[]{work.resolve("http.json").toString(),work.resolve("policies.json").toString(),work.resolve("actual.json").toString()});
                var result = observed.addObject().put("name",profile.get("name").asText()).put("restore",restore).putArray("responses");
                for(var row : JSON.readTree(work.resolve("actual.json").toFile())) {
                    var decision=result.addObject();
                    for(String key:new String[]{"name","status","contentType","json"}) decision.set(key,row.get(key));
                }
            }
        }
        if (args.length == 3 && !JSON.readTree(Path.of(args[2]).toFile()).equals(observed)) {
            throw new AssertionError("original file-order HTTP observations changed");
        }
        JSON.writeValue(output.toFile(),observed);
    }
}
