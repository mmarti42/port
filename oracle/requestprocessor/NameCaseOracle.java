package org.apache.ranger.plugin.policyengine;

import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.text.BreakIterator;
import java.util.*;
import java.util.zip.*;
import org.junit.Test;
import static org.junit.Assert.assertEquals;

public final class NameCaseOracle {
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final Path FIXTURE = Path.of("/fixtures/requestprocessor/name_case.json.gz");
    private static final String WORDS = "name_sigma_words.gz";

    public static void main(String[] args) throws Exception {
        try (var output = new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))), StandardCharsets.UTF_8)) {
            GSON.toJson(observe(), output);
        }
        try (var output = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]).resolveSibling(WORDS)))) {
            output.write(sigmaContexts());
        }
    }

    @Test public void caseMappingAndFinalSigma() throws Exception {
        try (var reader = new InputStreamReader(new GZIPInputStream(Files.newInputStream(FIXTURE)), StandardCharsets.UTF_8)) {
            assertEquals(GSON.fromJson(reader, JsonObject.class), observe());
        }
    }

    @Test public void greenplumCasedPrincipals() throws Exception {
        BackreferenceOracle.checkMappedPrincipals("case_lower_access.json");
        BackreferenceOracle.checkMappedPrincipals("case_upper_access.json");
    }

    @Test public void localeContextScalars() throws Exception {
        var digest = MessageDigest.getInstance("SHA-256");
        var tr = Locale.forLanguageTag("tr");
        var lt = Locale.forLanguageTag("lt");
        // JDK's final-sigma test uses the default locale's word boundaries.
        for (var locale : List.of(tr, Locale.forLanguageTag("az"), lt)) {
            assertEquals(BreakIterator.getWordInstance(Locale.ROOT), BreakIterator.getWordInstance(locale));
        }
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            if (cp >= 0xd800 && cp <= 0xdfff) continue;
            String c = Character.toString(cp);
            int flags = 0;
            if (("J" + c + "\u0301").toLowerCase(lt).startsWith("j\u0307")) {
                // CCC 230 stops the Turkish scan; other nonzero classes allow it.
                flags = cp != 0x307 && ("I" + c + "\u0307").toLowerCase(tr).startsWith("i") ? 2 : 1;
            }
            String upper = ("a" + c).toUpperCase(lt);
            if (!("a" + c + "\u0307").toUpperCase(lt).equals(upper + "\u0307")) flags |= 4;
            digest.update((byte) flags);
        }
        String expected = Files.readString(FIXTURE.resolveSibling("name-locale/context.sha256")).trim();
        assertEquals(expected, HexFormat.of().formatHex(digest.digest()));
    }

    @Test public void allScalarWordContexts() throws Exception {
        try (var expected = new GZIPInputStream(Files.newInputStream(FIXTURE.resolveSibling(WORDS)))) {
            org.junit.Assert.assertArrayEquals(expected.readAllBytes(), sigmaContexts());
        }
    }

    private static byte[] sigmaContexts() {
        var mask = new ByteArrayOutputStream();
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            if (cp >= 0xd800 && cp <= 0xdfff) continue;
            var value = Character.toString(cp);
            var inputs = List.of("AΣ" + value + "A", "A" + value + "Σ", value + "Σ", "AΣ" + value,
                    "AΣ1" + value + "1A", "AΣ'" + value, "AΣ" + value + "ͅ", "A" + value + "1Σ");
            int flags = 0;
            for (int i = 0; i < inputs.size(); i++) {
                String lower = inputs.get(i).toLowerCase(Locale.US);
                boolean isFinal = i == 1 || i == 2 || i == 7 ? lower.endsWith("ς") : lower.startsWith("aς");
                if (isFinal) flags |= 1 << i;
            }
            mask.write(flags);
        }
        return mask.toByteArray();
    }

    private static JsonObject observe() throws Exception {
        var result = new JsonObject();
        var digest = MessageDigest.getInstance("SHA-256");
        int count = 0;
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            if (cp >= 0xd800 && cp <= 0xdfff) continue;
            String input = Character.toString(cp);
            String lower = input.toLowerCase(Locale.US), upper = input.toUpperCase(Locale.US);
            assertEquals(lower, input.toLowerCase(Locale.ROOT));
            assertEquals(upper, input.toUpperCase(Locale.ROOT));
            for (String output : List.of(lower, upper)) {
                digest.update(output.getBytes(StandardCharsets.UTF_8));
                digest.update((byte) 0xff); // separator outside valid UTF-8
            }
            count++;
        }
        result.addProperty("scalarCount", count);
        result.addProperty("digest", HexFormat.of().formatHex(digest.digest()));
        String[] chars = {"A","q","Σ","Ω","א","क","ค","中","々","か","ア","ー","1","Ⅵ","②","ʰ",
                "́","ͅ","\u200c","\u200d","\u00ad","\u0964","\u00a0"," ",",","'","’","-",
                "_","$","%","&",".","/","🫠","𐐀","𐐨","𐕰","𐕺","𐌰","😀","𐐷","🅰","Ⓐ","𑇂","𝟎","﹏","‧"};
        var inputs = new LinkedHashSet<String>();
        for (String a : chars) for (String b : chars) {
            inputs.add("AΣ" + a + b + "A");
            inputs.add("A" + a + b + "Σ");
            inputs.add(a + "Σ" + b);
        }
        Random random = new Random(290026);
        for (int i = 0; i < 6000; i++) {
            var value = new StringBuilder();
            int prefix = random.nextInt(7), suffix = random.nextInt(7);
            for (int j = 0; j < prefix; j++) value.append(chars[random.nextInt(chars.length)]);
            value.append("Σ");
            for (int j = 0; j < suffix; j++) value.append(chars[random.nextInt(chars.length)]);
            inputs.add(value.toString());
        }
        var cases = new JsonArray();
        for (String input : inputs) {
            var row = new JsonArray();
            row.add(input);
            String lower = input.toLowerCase(Locale.US);
            assertEquals(input, lower, input.toLowerCase(Locale.ROOT));
            row.add(lower);
            cases.add(row);
        }
        result.add("strings", cases);
        return result;
    }
}
