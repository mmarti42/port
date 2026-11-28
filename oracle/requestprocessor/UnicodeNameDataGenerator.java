package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.GZIPOutputStream;

/** Offline table for java.lang.Character.codePointOf in the pinned JDK. */
public final class UnicodeNameDataGenerator {
    public static void main(String[] args) throws Exception {
        Map<String,Integer> names = new LinkedHashMap<>();
        Map<String,List<Integer>> byBlock = new TreeMap<>();
        Map<Integer,String> upperASCII = new TreeMap<>();
        int count = 0;
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            if (cp > 127) {
                String upper = Character.toString(cp).toUpperCase(Locale.ROOT);
                if (upper.chars().allMatch(c -> c < 128)) upperASCII.put(cp, upper);
            }
            String name = Character.getName(cp);
            if (name == null) continue;
            if (Character.codePointOf(name) != cp || !name.chars().allMatch(c -> c < 128 && c != '?')) {
                throw new IllegalStateException("Noncanonical or non-ASCII name for " + cp + ": " + name);
            }
            count++;
            var block = Character.UnicodeBlock.of(cp);
            String prefix = block == null ? "" : block.toString().replace('_', ' ');
            String hex = Integer.toHexString(cp).toUpperCase(Locale.ROOT);
            if (!prefix.isEmpty() && name.equals(prefix + " " + hex)) {
                var ranges = byBlock.computeIfAbsent(prefix, k -> new ArrayList<>());
                int n = ranges.size();
                if (n > 0 && ranges.get(n - 1) == cp - 1) ranges.set(n - 1, cp);
                else { ranges.add(cp); ranges.add(cp); }
            } else {
                names.put(name, cp);
            }
        }
        var data = new LinkedHashMap<String,Object>();
        data.put("javaVersion", System.getProperty("java.runtime.version"));
        data.put("count", count);
        data.put("names", names);
        data.put("byBlock", byBlock);
        data.put("upperASCII", upperASCII);
        try (var out = new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))), StandardCharsets.UTF_8)) {
            new Gson().toJson(data, out);
        }
        System.out.printf("Temurin names: %d total, %d explicit, %d algorithmic blocks, %d non-ASCII upper mappings%n",
                          count, names.size(), byBlock.size(), upperASCII.size());
    }
}
