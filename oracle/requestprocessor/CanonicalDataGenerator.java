package org.apache.ranger.plugin.policyengine;

import com.google.gson.GsonBuilder;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;

/**
 * Build the finite index of multicodepoint strings that NFC composes to one scalar within one JDK
 * grapheme. The maximum length comes from the pinned JDK.
 */
public final class CanonicalDataGenerator {
  private static final Pattern GRAPHEME = Pattern.compile("\\X");
  private final Map<String, List<String>> aliases = new HashMap<>();
  private final SortedMap<String, Integer> sequences = new TreeMap<>();
  private int maxLength;

  public static void main(String[] args) throws Exception {
    var generator = new CanonicalDataGenerator();
    var data = generator.generate();
    try (var output = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0])));
        var writer = new OutputStreamWriter(output, StandardCharsets.UTF_8)) {
      new GsonBuilder().disableHtmlEscaping().create().toJson(data, writer);
    }
    System.out.printf(
        "%d distinct grapheme sequences, max %d code points%n",
        generator.sequences.size(), generator.maxLength);
  }

  private Map<String, Object> generate() {
    var targets = new TreeMap<Integer, String>();
    for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
      if (!Character.isDefined(cp) || cp >= 0xd800 && cp <= 0xdfff) continue;
      String original = Character.toString(cp);
      String nfd = Normalizer.normalize(original, Normalizer.Form.NFD);
      if (original.equals(nfd)) continue;
      aliases.computeIfAbsent(nfd, k -> new ArrayList<>()).add(original);
      if (nfd.codePointCount(0, nfd.length()) > 1
          && Normalizer.isNormalized(original, Normalizer.Form.NFC)) {
        targets.put(cp, nfd);
      }
    }
    // NFD only decomposes and reorders code points. Every spelling of a
    // single NFC result therefore partitions a permutation of its NFD.
    for (var target : targets.entrySet()) {
      int[] parts = target.getValue().codePoints().toArray();
      maxLength = Math.max(maxLength, parts.length);
      permute(parts, 0, target.getKey());
    }
    var classes =
        List.of(
            "OTHER",
            "CR",
            "LF",
            "CONTROL",
            "EXTEND",
            "ZWJ",
            "RI",
            "PREPEND",
            "SPACINGMARK",
            "L",
            "V",
            "T",
            "LV",
            "LVT",
            "EXTENDED_PICTOGRAPHIC");
    var representatives =
        List.of(
            "a", "\r", "\n", "\u0001", "\u0301", "\u200d", "🇦", "\u0600", "ः", "ᄀ", "ᅡ", "ᆨ", "가",
            "각", "👩");
    var joins = new ArrayList<Integer>();
    for (String first : representatives) {
      int mask = 0;
      for (int i = 0; i < representatives.size(); i++) {
        if (GRAPHEME.matcher(first + representatives.get(i)).matches()) mask |= 1 << i;
      }
      joins.add(mask);
    }
    var data = new LinkedHashMap<String, Object>();
    data.put("javaVersion", System.getProperty("java.runtime.version"));
    data.put("maxLength", maxLength);
    data.put("classes", classes);
    data.put("joins", joins);
    data.put("sequences", sequences);
    return data;
  }

  private void permute(int[] parts, int from, int target) {
    if (from == parts.length) {
      partition(parts, 0, "", target);
      return;
    }
    for (int i = from; i < parts.length; i++) {
      int tmp = parts[from];
      parts[from] = parts[i];
      parts[i] = tmp;
      permute(parts, from + 1, target);
      tmp = parts[from];
      parts[from] = parts[i];
      parts[i] = tmp;
    }
  }

  private void partition(int[] parts, int from, String prefix, int target) {
    if (from == parts.length) {
      if (prefix.codePointCount(0, prefix.length()) > 1
          && Normalizer.normalize(prefix, Normalizer.Form.NFC).equals(Character.toString(target))
          && GRAPHEME.matcher(prefix).matches()) {
        sequences.put(prefix, target);
      }
      return;
    }
    partition(parts, from + 1, prefix + Character.toString(parts[from]), target);
    for (int end = from + 1; end <= parts.length; end++) {
      var chunk = new String(parts, from, end - from);
      for (var alias : aliases.getOrDefault(chunk, Collections.emptyList())) {
        partition(parts, end, prefix + alias, target);
      }
    }
  }
}
