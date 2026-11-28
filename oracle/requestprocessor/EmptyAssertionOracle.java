package org.apache.ranger.plugin.policyengine;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.google.gson.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;
import org.slf4j.LoggerFactory;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.zip.*;
import static org.junit.Assert.assertEquals;

public class EmptyAssertionOracle {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
    static final String FILENAME = "empty_assertions.json.gz";

    @Test public void greenplumAssertionPrincipals() throws Exception {
        BackreferenceOracle.checkMappedPrincipals("assertion_access.json");
    }

    @Test public void utf16PositionsAndReplacements() throws Exception {
        try (var in = new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/requestprocessor", FILENAME)));
             var reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            assertEquals(JSON.fromJson(reader, JsonArray.class), observe());
        }
    }
    public static void main(String[] args) throws Exception {
        try (var out = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0])));
             var writer = new OutputStreamWriter(out, StandardCharsets.UTF_8)) {
            JSON.toJson(observe(), writer);
        }
    }
    private static List<String> inputs() {
        String[] alphabet = {"a", "_", " ", "0", "é", "𐐀", "😀", "𝅧", "𝗔", "🇬", "️", "\u0301", "\r", "\n", "\u2028", "\udb40\udd00"};
        var inputs = new LinkedHashSet<String>();
        inputs.add("");
        for (var a : alphabet) {
            inputs.add(a);
            for (var b : alphabet) inputs.add(a + b);
        }
        var random = new Random(290020);
        for (int i = 0; i < 150; i++) {
            var sample = new StringBuilder();
            for (int j = 2 + random.nextInt(8); j > 0; j--) sample.append(alphabet[random.nextInt(alphabet.length)]);
            inputs.add(sample.toString());
        }
        return new ArrayList<>(inputs);
    }
    private static JsonArray observe() {
        var log = (Logger) LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        var previous = log.getLevel();
        log.setLevel(Level.OFF);
        try {
            var result = new JsonArray();
            var inputs = inputs();
            for (String source : List.of("\\A","^","(?m:^)","$","(?md:$)","\\z","\\Z","\\b","\\B","(?U)\\b",
                "(?U:\\B)","(?:\\b)","(?:)","(?=a)","(?!a)","(?=.)","(?s:(?=.))","(?iu:(?=k))","(?!.)")) {
                var pattern = Pattern.compile(source);
                var mapper = new RegEx();
                mapper.init("greenplum_user", List.of("s~"+source+"~<$0>~"), "~");
                for (String input : inputs) {
                    var row = new JsonObject();
                    row.addProperty("pattern", source);
                    row.addProperty("input", input);
                    var hits = new JsonArray();
                    var matcher = pattern.matcher(input);
                    while (matcher.find()) hits.add(matcher.start());
                    row.add("positions", hits);
                    row.addProperty("whole", pattern.matcher(input).matches());
                    String mapped = mapper.transform(input);
                    row.add("mapped", JSON.toJsonTree(mapped.chars().toArray()));
                    row.addProperty("unpaired", mapped.codePoints().anyMatch(cp -> cp >= 0xd800 && cp <= 0xdfff));
                    String first = pattern.matcher(input).replaceFirst("<$0>");
                    row.add("first", JSON.toJsonTree(first.chars().toArray()));
                    row.addProperty("firstUnpaired", first.codePoints().anyMatch(cp -> cp >= 0xd800 && cp <= 0xdfff));
                    result.add(row);
                }
            }
            System.out.println("EMPTY_ASSERTION_OBSERVATIONS " + result.size());
            return result;
        } finally {
            log.setLevel(previous);
        }
    }
}
