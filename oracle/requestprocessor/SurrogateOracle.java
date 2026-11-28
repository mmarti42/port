package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.assertEquals;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;
import org.slf4j.LoggerFactory;

public final class SurrogateOracle {
  private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final String FILE = "surrogates.json.gz";

  public static void main(String[] args) throws Exception {
    try (var out =
        new OutputStreamWriter(
            new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))),
            StandardCharsets.UTF_8)) {
      GSON.toJson(observations(), out);
    }
  }

  @Test
  public void surrogateAtomsAndChains() throws Exception {
    try (var in =
        new InputStreamReader(
            new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/requestprocessor", FILE))),
            StandardCharsets.UTF_8)) {
      assertEquals(GSON.fromJson(in, JsonObject.class), observations());
    }
  }

  @Test
  public void greenplumRecoveredPrincipals() throws Exception {
    BackreferenceOracle.checkMappedPrincipals("surrogate_access.json");
  }

  private static JsonObject observations() {
    var inputs =
        new LinkedHashSet<>(
            List.of(
                "", "😀x", "😀xx", "🙂x", "😀🙂x", "ax", "ab", "x", "😀a", "😀😀x", "𐐀x", "🫠x"));
    var alphabet =
        List.of("a", "b", "x", "😀", "🙂", "𐐀", "́", " ", "!", "\uFFFF", "\uDBFF\uDFFF");
    for (var first : alphabet) for (var second : alphabet) inputs.add(first + second);
    var random = new Random(290023);
    for (int i = 0; i < 150; i++) {
      var input = new StringBuilder();
      for (int j = 1 + random.nextInt(12); j > 0; j--)
        input.append(alphabet.get(random.nextInt(alphabet.size())));
      inputs.add(input.toString());
    }
    var find = new JsonArray();
    for (var source :
        List.of(
            "\\uD83D",
            "\\uDE00",
            "\\x{D83D}",
            "\\x{de00}",
            "\\N{HIGH SURROGATES D83D}",
            "[\\N{LOW SURROGATES DE00}]",
            "[\\uD800-\\uDFFF]",
            "[^\\uD83D]",
            "[\\uDE00x]",
            "[a-z&&[^\\uDE00]]",
            "[\\uDE00&&[^a]]",
            "(?<=\\uDE00)x",
            "(?<!\\uDE00)x",
            "(?<=\\N{LOW SURROGATES DE00})x",
            "(?<!\\uD83D)x",
            "(?<=([\\uDC00-\\uDFFF]))x",
            "(?<=(\\uDE00))x",
            "(?<=([\\uDE00a]?))x",
            "(?=\\uDE00)",
            "\\uDE00|(?=.)",
            "(?:\\uDE00)?",
            "(?=.)|\\uDE00",
            "(?=(\\uDE00|.))",
            "(?<=[^\\uDE00])x",
            "(?<=(.))x|\\uDE00",
            "\\uDE00\\uD83D",
            "\\x{D83D}\\uDE00",
            "\\N{HIGH SURROGATES D83D}\\uDE00",
            "\\uD83D\\uDE00",
            "(?i:\\uDE00)",
            "(?iu:[\\uDE00])",
            "(?<=(a|\\uDE00))x")) {
      var pattern = Pattern.compile(source);
      for (String input : inputs) {
        var matcher = pattern.matcher(input);
        var hits = new JsonArray();
        while (matcher.find()) {
          var groups = new JsonArray();
          for (int i = 0; i <= matcher.groupCount(); i++) {
            groups.add(matcher.start(i));
            groups.add(matcher.end(i));
          }
          hits.add(groups);
        }
        var row = new JsonObject();
        row.addProperty("pattern", source);
        row.addProperty("input", input);
        row.add("hits", hits);
        row.addProperty("whole", matcher.matches());
        String replacement = matcher.groupCount() > 0 ? "<$0/$1>" : "<$0>";
        row.addProperty("replacement", replacement);
        row.add("output", GSON.toJsonTree(matcher.replaceAll(replacement).chars().toArray()));
        find.add(row);
      }
    }
    var chains = new JsonArray();
    var low = "s~\\uDE00~S~";
    var split = "s~(?<=(.))x~$1~";
    var logger = (Logger) LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
    var previous = logger.getLevel();
    logger.setLevel(Level.OFF);
    try {
      for (var rules :
          List.of(
              List.of(split),
              List.of(split, low),
              List.of(split, "s~[\\N{LOW SURROGATES DE00}]~~"),
              List.of(split, "s~\\uD83D~H~", low),
              List.of(split, low, "s~\\uDE42~M~"),
              List.of(split, "s~^.*$~reader~"),
              List.of(split, "s~(?<=\\uDE00)\\uDE00~S~"),
              List.of(split, "s~(x+)~$99~", low),
              List.of(split, "s~a~b~", low),
              List.of(split, "s~(a)(?<=\\1)b~stop~", low),
              List.of("s~\\B~!~", "s~[\\uD800-\\uDFFF]~R~"),
              List.of("s~(?c:[^a])~<$0>~", "s~[\\uD800-\\uDFFF]~R~"))) {
        RegEx mapper = new RegEx();
        mapper.init("user", rules, "~");
        for (var input : inputs) {
          var row = new JsonObject();
          row.add("rules", GSON.toJsonTree(rules));
          row.addProperty("input", input);
          row.add("output", GSON.toJsonTree(mapper.transform(input).chars().toArray()));
          chains.add(row);
        }
      }
    } finally {
      logger.setLevel(previous);
    }
    var out = new JsonObject();
    out.add("find", find);
    out.add("chains", chains);
    System.out.println(
        "SURROGATE_JDK " + find.size() + " pattern observations and " + chains.size() + " chains");
    return out;
  }
}
