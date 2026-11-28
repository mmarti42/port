import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import org.apache.commons.lang3.StringUtils;

/** The Commons Lang predicates used by Ranger's literal resource matchers. */
public final class ResourceTextOracle {
    public static void main(String[] args) throws Exception {
        JsonObject fixture = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
        JsonArray strings = fixture.getAsJsonArray("strings");
        JsonArray expected = fixture.getAsJsonArray("results");
        JsonArray results = new JsonArray();
        for (JsonElement sample : strings) {
            String pattern = sample.getAsString();
            byte[] row = new byte[strings.size()];
            for (int i = 0; i < row.length; i++) {
                String value = strings.get(i).getAsString();
                int mask = 0;
                if (StringUtils.equals(value, pattern)) mask |= 1;
                if (StringUtils.startsWith(value, pattern)) mask |= 2;
                if (StringUtils.endsWith(value, pattern)) mask |= 4;
                if (StringUtils.equalsIgnoreCase(value, pattern)) mask |= 8;
                if (StringUtils.startsWithIgnoreCase(value, pattern)) mask |= 16;
                if (StringUtils.endsWithIgnoreCase(value, pattern)) mask |= 32;
                row[i] = (byte) mask;
            }
            results.add(Base64.getEncoder().encodeToString(row));
        }
        if (args.length == 2) {
            Files.writeString(Path.of(args[1]), results.toString());
        } else if (!results.equals(expected)) {
            throw new AssertionError("resource string comparison differs from Commons Lang");
        }
        System.out.printf("RESOURCE_TEXT %d comparisons%n", 6 * strings.size() * strings.size());
    }
}
