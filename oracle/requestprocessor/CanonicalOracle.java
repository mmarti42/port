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

public final class CanonicalOracle {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final List<String> masks =
      List.of(
          "(?c)[\\s\\S]",
          "(?c)\\p{L}",
          "(?c)[가-힣]",
          "(?c)[^가-힣]",
          "(?c)[\\p{Lu}]",
          "(?c)[éÅǺ]",
          "(?c)[\\p{L}&&[^\\p{IsLatin}]]");

  private static JsonObject read(Path file) throws Exception {
    try (var reader =
        new InputStreamReader(
            new GZIPInputStream(Files.newInputStream(file)), StandardCharsets.UTF_8)) {
      return JSON.fromJson(reader, JsonObject.class);
    }
  }

  public static void main(String[] args) throws Exception {
    var recorded = observe(read(Path.of(args[0])).getAsJsonObject("sequences").keySet());
    try (var writer =
        new OutputStreamWriter(
            new GZIPOutputStream(Files.newOutputStream(Path.of(args[1]))),
            StandardCharsets.UTF_8)) {
      JSON.toJson(recorded, writer);
    }
  }

  @Test
  public void canonicalClasses() throws Exception {
    var expected = read(Path.of("/fixtures/requestprocessor/canonical_cases.json.gz"));
    var inputs = expected.getAsJsonObject("whole").keySet();
    assertEquals(expected, observe(inputs));
    var matcher = Pattern.compile("(?c)\\B").matcher("𐐀😀a");
    assertEquals(List.of(1, 3), matcher.results().map(m -> m.start()).toList());
    assertEquals("𐐀😀a", matcher.replaceAll("$0"));
  }

  @Test
  public void greenplumCanonicalPrincipals() throws Exception {
    BackreferenceOracle.checkMappedPrincipals("canonical_access.json");
  }

  private static JsonObject observe(Set<String> indexed) {
    var result = new JsonObject();
    result.add("masks", JSON.toJsonTree(masks));
    var compiled = masks.stream().map(Pattern::compile).toList();
    var whole = new JsonObject();
    for (String input : indexed) {
      int matched = 0;
      for (int i = 0; i < compiled.size(); i++)
        if (compiled.get(i).matcher(input).matches()) matched |= 1 << i;
      whole.addProperty(input, matched);
    }
    result.add("whole", whole);
    var rows = new JsonArray();
    var log = (Logger) LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
    var level = log.getLevel();
    log.setLevel(Level.OFF);
    try {
      var inputs =
          new LinkedHashSet<>(
              List.of(
                  "", "a", "A", "é", "é", "éé", "😀", "a😀", "😀́", "𐐀́", "́", "ȩ́", "ȩ́", "Á",
                  "Å", "Å", "Å", "Ǻ", "Á̊", "Ǻ", "Ǻ", "ά", "ά", "가", "가", "각", "각", "각",
                  "xéx", "xéx", "가é", "éé", "éé", "áb", "áx", "á", "á́", "á", "😀x", "x",
                  "\r\n", "👩‍👧", "🇬🇧", "\u0600a", "x\u0301", "éX", "éX", "éxy", "éxy"));
      var random = new Random(290021);
      var alphabet =
          List.of("a", "A", "é", "e", "́", "̊", "Μ", "😀", "ᄀ", "ᅡ", "ᆨ", "각", "x", "𐐀", "̧́");
      for (int i = 0; i < 80; i++) {
        var s = new StringBuilder();
        for (int j = 1 + random.nextInt(6); j > 0; j--)
          s.append(alphabet.get(random.nextInt(alphabet.size())));
        inputs.add(s.toString());
      }
      for (String source :
          List.of(
              "(?c)é",
              "(?c)é",
              "(?c)[é]",
              "(?c:[é])",
              "(?c)[é]",
              "(?c)[a]",
              "(?c)[a-z]",
              "(?c)\\w",
              "(?c).",
              "(?c)\\p{L}",
              "(?c)\\p{Lu}",
              "(?c)\\p{Cs}",
              "(?c)[^x]",
              "(?c)[\\s\\S]",
              "(?c)[가-힣]",
              "(?c)[ÅǺ]",
              "(?c)\\N{LATIN SMALL LETTER E WITH ACUTE}",
              "(?ci)[é]",
              "(?ciu)[é]",
              "(?c)[έά]",
              "(?c:[é])(?-c:[é])",
              "(?c)[é]+",
              "(?c)(?<item>[é])\\k<item>",
              "(?c)(?=[é])[é]",
              "(?c)[ǺÅ](?-c:\\p{M})",
              "(?c)[^x](?-c:\\p{M})",
              "(?c)(?<=[é])x",
              "(?c)(?<![é])x",
              "(?c)(?<=a[é])x",
              "(?c)(?<=(?:[é]|x))x",
              "(?c)[é]{1,2}x",
              "(?c)([é]|é)x",
              "(?c)\\Q[é]\\E",
              "(?c)\\p{L}(?-c)\\p{L}",
              "(?c)[\\p{L}&&[^\\p{Lu}]]",
              "(?c)[^é]",
              "(?c)[^😀]",
              "(?c)[^\\x{1F600}]",
              "(?c)[^\\N{GRINNING FACE}]",
              "(?c)\\P{Lu}",
              "(?c)[^\\P{Cs}]",
              "(?c:[^x])")) {
        var p = Pattern.compile(source);
        var mapper = new RegEx();
        mapper.init("greenplum_user", List.of("s~" + source + "~<$0>~"), "~");
        for (String input : inputs) {
          var row = new JsonObject();
          row.addProperty("pattern", source);
          row.addProperty("input", input);
          var m = p.matcher(input);
          var pos = new JsonArray();
          while (m.find()) {
            pos.add(m.start());
            pos.add(m.end());
          }
          row.add("positions", pos);
          row.addProperty("matches", p.matcher(input).matches());
          String mapped = mapper.transform(input);
          row.add("mapped", JSON.toJsonTree(mapped.chars().toArray()));
          row.addProperty(
              "unpaired", mapped.codePoints().anyMatch(cp -> cp >= 0xd800 && cp <= 0xdfff));
          m.reset();
          row.addProperty(
              "firstUnpaired",
              m.find() && m.group().codePoints().anyMatch(cp -> cp >= 0xd800 && cp <= 0xdfff));
          rows.add(row);
        }
      }
    } finally {
      log.setLevel(level);
    }
    result.add("cases", rows);
    System.out.printf(
        "CANONICAL_JDK %d whole-class comparisons, %d focused searches%n",
        whole.size() * masks.size(), rows.size());
    return result;
  }
}
