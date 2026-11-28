package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.assertEquals;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;
import org.slf4j.LoggerFactory;

public final class LookbehindOracle {
  private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
  private static final String FILE = "lookbehind_cases.json.gz";

  public static void main(String[] args) throws Exception {
    try (var out =
        new OutputStreamWriter(
            new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))),
            StandardCharsets.UTF_8)) {
      JSON.toJson(observe(), out);
    }
  }

  @Test
  public void forwardSearchAndCaptureLifetime() throws Exception {
    try (var in =
        new InputStreamReader(
            new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/requestprocessor", FILE))),
            StandardCharsets.UTF_8)) {
      assertEquals(JSON.fromJson(in, JsonArray.class), observe());
    }
  }

  @Test
  public void greenplumLookbehindPrincipals() throws Exception {
    var logger = (Logger) LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
    var previous = logger.getLevel();
    logger.setLevel(Level.OFF);
    try {
      var match = Pattern.compile("(?<=^(.a?))x").matcher("😀x");
      assertEquals(true, match.find());
      assertEquals(0, match.start(1));
      assertEquals(2, match.end(1));
      BackreferenceOracle.checkMappedPrincipals("lookbehind_access.json");
    } finally {
      logger.setLevel(previous);
    }
  }

  private static JsonArray observe() {
    var cases = new JsonArray();
    var alphabet = List.of("a", "A", "b", "c", "x", "!", "😀", "𐐀", "é", "́");
    var inputs =
        new LinkedHashSet<>(
            List.of(
                "", "aaabaa", "abax", "abac", "aabc", "aabbb", "bb", "😀x", "😀😀x", "éx", "éx",
                "aaab!", "aaab", "aba", "abba", "abcb", "aabcb", "abcabc", "aaacba", "xybx",
                "xaya"));
    for (var a : alphabet) for (var b : alphabet) inputs.add(a + b);
    var random = new Random(290022);
    for (int i = 0; i < 200; i++) {
      var s = new StringBuilder();
      for (int j = 1 + random.nextInt(14); j > 0; j--)
        s.append(alphabet.get(random.nextInt(alphabet.size())));
      inputs.add(s.toString());
    }
    var log = (Logger) LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
    var level = log.getLevel();
    log.setLevel(Level.OFF);
    try {
      for (String source :
          List.of(
              "(?<=(a+))b",
              "(?<=(aa|a))b",
              "(a)(?<=\\1)b",
              "(?<=(a*)a)b",
              "(?<=(a+?)a)b",
              "(?<=(a+)b)c",
              "(?<=(a+)(b?))c",
              "(?<=(a|ab)+)c",
              "(?<=(?:a|b){1,2})c",
              "(?<=(?:a+){2})b",
              "(?<=(?:(a+))?)b",
              "(?<=(?:a|b)?)c",
              "(?<=(?:a|b)++)c",
              "(?<=(a|aa){1})b",
              "(?<=a(?=\\1))b",
              "(a)(?<=(?:\\1){0})b",
              "(?<=(a+))b\\1",
              "(?<!(a+))b|b\\1",
              "(?:(?<=(a+))x|b)\\1",
              "(?:(?<!(a+))b|b)\\1",
              "(?:(?<=(a+))b(?!)|b)\\1",
              "(?<=(.))x",
              "(?<=(.{1,2}))x",
              "(?<=(.[😀]?))x",
              "(?<=(.+?))x",
              "(?c)(?<=(?:[é]|x))x",
              "(?<=(?:a)(a(?=b)|ab))c",
              "(?<=(?=(a+))a)b",
              "(?<=(a)?b)c",
              "(?<=(a{1,2})\\1)b",
              "(?i)(?<=(?<n>a+))b\\k<n>",
              "(?iu)(?<=(?<n>é+))b\\k<n>",
              "(?<=((a)?x|b))c",
              "(?<=((a|b){1,2}))c",
              "(?<!(a{1,2}))x|(b)",
              "(?<=(a|b)+?)x",
              "(?<=(?:a|ab){1,2}+)c",
              "(?<=((?>a|b)){1,2})c",
              "(?<=(a?)a?)b",
              "(?<=(a)?a)b",
              "(?<=(a)*)b",
              "(?<=(a)+)b",
              "(?<=(a){1,2})b",
              "(?<=(a)?)b",
              "(?<=(a{2,5}))b",
              "(?<=(?<n>aa|a))b",
              "(?<=(b|a))x|(?<=(x|a))b",
              "(?<=(a))(?<!(b))x",
              "(?<=(a+))b|b",
              "(?<=a(?=(b)))b",
              "(?<=(a))b(?<=(b))c",
              "(?<=(a))b(?:x|\\1)",
              "(?<=(a))b(?!)|b",
              "(?<=(a))(?=b)x|b",
              "(?<=(a+))b(?<=(b|ab))c",
              "(?<=(?:[ab]{1,2})(a?))c",
              "(?<=(a))b(?=c)|b",
              "(?<=(a)++)b",
              "(?<=(a)??)b",
              "(?<=((a)(?:b)?))c",
              "(?<=(a))z|a(?<=(a))b",
              "(?<=(?<n>a+))b(?iu:\\k<n>)",
              "(?<=(aa+?))c",
              "(?<=(aa++))c",
              "(?<=(a(b)+))c",
              "(?<=(a(a+?)))c",
              "(?<=(aa{0,2147483647}))c",
              "(?<=(a(?:b{1,2147483647})))c",
              "(?<=(a+b+))c",
              "(?<=(a+b*))c",
              "(?<=(a+?b+?))c",
              "(?<=(a++b++))c",
              "(?<=((ab)+))c",
              "(?<=(a{1,}b))c",
              "(?<=(a?b?))c",
              "(?<=(a+.{0,100}))c",
              "(?<=(a{2147483646}bb))c",
              "(?<=(a+b+c*))c",
              "(?<=(a+a?a?a?))c",
              "(?<!(a+a?a?a?))c",
              "(?<=😀+ab)c")) {
        Pattern p = null;
        try {
          p = Pattern.compile(source);
        } catch (PatternSyntaxException ignored) {
        }
        var replacement = new StringJoiner("/", "<", ">");
        for (int g = 0; g <= (p == null ? 0 : p.matcher("").groupCount()); g++)
          replacement.add("$" + g);
        if (source.contains("(?<n>")) replacement.add("${n}");
        var mapper = new RegEx();
        mapper.init(
            "gp_name", List.of("s~^gp:~~", "s~" + source + "~" + replacement + "~", "s~!~Z~"), "~");
        for (String input : inputs) {
          var row = new JsonObject();
          row.addProperty("pattern", source);
          row.addProperty("input", input);
          row.addProperty("replacement", replacement.toString());
          row.addProperty("valid", p != null);
          var hits = new JsonArray();
          if (p != null) {
            var m = p.matcher(input);
            while (m.find()) {
              var hit = new JsonArray();
              for (int i = 0; i <= m.groupCount(); i++) {
                hit.add(m.start(i));
                hit.add(m.end(i));
              }
              hits.add(hit);
            }
            row.addProperty("whole", p.matcher(input).matches());
          }
          row.add("captures", hits);
          row.add("mapped", JSON.toJsonTree(mapper.transform("gp:" + input).chars().toArray()));
          cases.add(row);
        }
      }
    } finally {
      log.setLevel(level);
    }
    System.out.println("LOOKBEHIND_JDK " + cases.size());
    return cases;
  }
}
