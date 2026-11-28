import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOCase;

/** Same Commons IO version and input order as the released Ranger wildcard matchers. */
public final class FilenamePatternOracle {
  public static void main(String[] args) throws Exception {
    JsonObject fixture =
        JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
    int length = fixture.get("maxLength").getAsInt();
    List<String> patterns =
        words(
            fixture.get("patternAlphabet").getAsString(),
            length,
            fixture.getAsJsonArray("extraPatterns"));
    List<String> values =
        words(
            fixture.get("valueAlphabet").getAsString(),
            length,
            fixture.getAsJsonArray("extraValues"));
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    for (String pattern : patterns) {
      for (IOCase rule : List.of(IOCase.SENSITIVE, IOCase.INSENSITIVE)) {
        for (String value : values) {
          digest.update((byte) (FilenameUtils.wildcardMatch(value, pattern, rule) ? 1 : 0));
        }
      }
    }
    String result = HexFormat.of().formatHex(digest.digest());
    System.out.printf(
        "FILENAME_PATTERNS %d results %s%n", patterns.size() * 2 * values.size(), result);
    if (!result.equals(fixture.get("sha256").getAsString())) {
      throw new AssertionError("different Commons IO results");
    }
  }

  private static List<String> words(String alphabet, int maxLength, JsonArray extra) {
    List<String> result = new ArrayList<>(List.of(""));
    int first = 0;
    for (int length = 1; length <= maxLength; length++) {
      int end = result.size();
      for (int i = first; i < end; i++) {
        for (char c : alphabet.toCharArray()) {
          result.add(result.get(i) + c);
        }
      }
      first = end;
    }
    for (JsonElement value : extra) result.add(value.getAsString());
    return result;
  }
}
