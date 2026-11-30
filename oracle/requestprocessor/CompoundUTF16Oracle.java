package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.assertEquals;

import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;

/** Hash each pattern's UTF-16 spans, first/all substitutions and Ranger name transform. */
public final class CompoundUTF16Oracle {
    private static final Gson JSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    private static final HexFormat HEX = HexFormat.of();

    static String units(String s) {
        var out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) out.append(HEX.toHexDigits(s.charAt(i)));
        return out.toString();
    }

    static String input(String hex) {
        var s = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 4)
            s.append((char)Integer.parseInt(hex.substring(i, i + 4), 16));
        return s.toString();
    }

    private static JsonObject observe(Path fixture, Writer trace) throws Exception {
        JsonObject data = JSON.fromJson(Files.readString(fixture), JsonObject.class);
        var prior = (ch.qos.logback.classic.Logger)org.slf4j.LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        var level = prior.getLevel();
        prior.setLevel(ch.qos.logback.classic.Level.OFF);
        try {
            for (var item : data.getAsJsonArray("patterns")) {
                var row = item.getAsJsonObject();
                String source = row.get("source").getAsString();
                Pattern p = Pattern.compile(source);
                String replacement = p.matcher("").groupCount() == 0 ? "<$0>" : "<$0/$1>";
                var mapper = new RegEx();
                mapper.init("user", List.of("s~" + source + "~" + replacement + "~"), "~");
                var digest = MessageDigest.getInstance("SHA-256");
                for (var value : data.getAsJsonArray("inputs")) {
                    String s = input(value.getAsString());
                    String observation = observeInput(p, s, replacement, mapper);
                    digest.update((observation + "\n").getBytes(StandardCharsets.US_ASCII));
                    if (trace != null) trace.write(source + "\t" + value.getAsString() + "\t" + observation + "\n");
                }
                row.addProperty("sha256", HEX.formatHex(digest.digest()));
            }
            for (var item : data.getAsJsonArray("scalarControls")) {
                var row = item.getAsJsonObject();
                var matcher = Pattern.compile(row.get("source").getAsString())
                        .matcher(input(row.get("input").getAsString()));
                boolean found = matcher.find();
                row.addProperty("found", found);
                row.addProperty("match", found ? units(matcher.group()) : "");
                row.addProperty("output", units(matcher.replaceAll("<$0>")));
            }
        } finally {
            prior.setLevel(level);
        }
        return data;
    }

    static String observeInput(Pattern pattern, String input, String replacement, RegEx mapper) {
        Matcher m = pattern.matcher(input);
        var spans = new StringBuilder();
        try {
            while (m.find()) {
                for (int g = 0; g <= m.groupCount(); g++)
                    spans.append(m.start(g)).append(':').append(m.end(g)).append(',');
                spans.append(';');
            }
        } catch (StringIndexOutOfBoundsException e) { spans.append('!'); }
        String whole;
        try { whole = String.valueOf(m.reset().matches()); }
        catch (StringIndexOutOfBoundsException e) { whole = "!"; }
        String first, all;
        try { first = units(m.reset().replaceFirst(replacement)); }
        catch (StringIndexOutOfBoundsException e) { first = "!"; }
        try { all = units(m.reset().replaceAll(replacement)); }
        catch (StringIndexOutOfBoundsException e) { all = "!"; }
        return spans + "|" + whole + "|" + first + "|" + all + "|" + units(mapper.transform(input));
    }

    @Test public void compoundUnpairedInput() throws Exception {
        verify("compound_utf16.json");
    }

    @Test public void supplementaryLiterals() throws Exception {
        verify("supplementary_utf16.json");
    }

    @Test public void graphemeAtoms() throws Exception {
        verify("grapheme_units.json");
    }

    @Test public void compoundGraphemeBoundaries() throws Exception {
        verify("grapheme_boundaries.json");
        verify("grapheme_groups.json");
        verify("grapheme_nested.json");
        verify("grapheme_loops.json");
        verify("grapheme_empty_loops.json");
        verify("grapheme_deterministic_empty.json");
        verify("grapheme_loop_captures.json");
        verify("grapheme_special_atoms.json");
        assertEquals("aba<ab>", Pattern.compile("(?:a?|b){2,}x|ab\\b{g}").matcher("abaab").replaceAll("<$0>"));
        assertEquals("<ab>cde", Pattern.compile(".{3}x|(?:){2}x|ab\\b{g}").matcher("abcde").replaceAll("<$0>"));
        assertEquals("<ab/>cde", Pattern.compile(".{3}x|(?:(a?)){2}x|ab\\b{g}").matcher("abcde").replaceAll("<$0/$1>"));
        assertEquals("<ab/b>", Pattern.compile("(?:(?=(a|b))[ab])+\\1\\b{g}").matcher("ab").replaceAll("<$0/$1>"));
        assertEquals("<aba/a>", Pattern.compile("(?:(?>(a|b)\\1?))+\\1\\b{g}").matcher("aba").replaceAll("<$0/$1>"));
        assertEquals("<\r\n>", Pattern.compile("\\R+\\b{g}").matcher("\r\n").replaceAll("<$0>"));
        try {
            Pattern.compile("\\B{g}");
            org.junit.Assert.fail("JDK rejects a grapheme suffix on the non-word boundary");
        } catch (PatternSyntaxException error) {
            assertEquals("Illegal repetition", error.getDescription());
        }
        var invalid = new RegEx();
        invalid.init("user", List.of("s~\\B{g}~X~"), "~");
        assertEquals("alice", invalid.transform("alice"));
        assertEquals(false, Pattern.compile("(?:a?b)+b|a\\b{g}\\p{M}").matcher("baba").find());
        assertEquals("<ab/a>", Pattern.compile("(?=(a|ab)b)x|ab\\b{g}").matcher("ab").replaceAll("<$0/$1>"));
        assertEquals("<ab>", Pattern.compile("(?:a|ab)+b|a\\b{g}\\p{M}").matcher("ab").replaceAll("<$0>"));
        assertEquals("a<b>", Pattern.compile("(?<=a)?b|a\\b{g}\\p{M}").matcher("ab").replaceAll("<$0>"));
        assertEquals("\r\n<\u0301/>", Pattern.compile("(ab)?+\\b{g}\\p{M}").matcher("\r\n\u0301").replaceAll("<$0/$1>"));
        for (String source : List.of("a(?=b)b\\b{g}", "(?<=a)b\\b{g}",
                                     "(?>a)b\\b{g}", "(?:ab)+\\b{g}")) {
            assertEquals(source, true, Pattern.compile(source).matcher("ab").find());
        }
    }

    @Test public void canonicalAtoms() throws Exception {
        verify("canonical_units.json");
        verify("word_boundaries.json");
    }

    @Test public void graphemeLookbehind() throws Exception {
        verify("grapheme_behind.json");
        for (String source : List.of("(?<=(?:\\X|ab){2})a", "(?<=(?:\\X){2})a", "(?<!(?<g>\\X){2})a")) {
            try {
                Pattern.compile(source);
                org.junit.Assert.fail("Expected JDK invalid lookbehind width: " + source);
            } catch (PatternSyntaxException error) {
                assertEquals("Look-behind group does not have an obvious maximum length", error.getDescription());
            }
        }
    }

    @Test public void wrappedLookbehindWidths() throws Exception {
        verify("lookbehind_overflow.json");
        verify("lookbehind_windows.json");
        assertEquals(true, Pattern.compile("(?<=😀+a?b?)c").matcher("😀abc123").find());
        Pattern.compile("(?<=a{2147483646}bbb)c");
        assertEquals(true, Pattern.compile("(?<=(😀+)ab)c").matcher("😀abc123").find());
    }

    private static void verify(String filename) throws Exception {
        var file = Path.of("/fixtures/requestprocessor", filename);
        var want = JSON.fromJson(Files.readString(file), JsonObject.class);
        assertEquals(want, observe(file, null));
        System.out.println("COMPOUND_UTF16 " + want.getAsJsonArray("patterns").size() + " x " +
                            want.getAsJsonArray("inputs").size() + " JDK Pattern/Ranger RegEx observations");
    }

    public static void main(String[] args) throws Exception {
        try (var trace = Files.newBufferedWriter(Path.of(args[2]))) {
            Files.writeString(Path.of(args[1]), JSON.toJson(observe(Path.of(args[0]), trace)) + "\n");
        }
    }
}
