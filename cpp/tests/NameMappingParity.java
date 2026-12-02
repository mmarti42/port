package org.apache.ranger.plugin.policyengine;

import com.google.gson.*;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.GZIPInputStream;

/** Compares principal strings directly, before policy lookup can conceal a difference. */
public final class NameMappingParity {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final String HANDLER = "org.apache.ranger.ugsyncutil.transform.RegEx";
    private static final String BASE = "ranger.plugins.conf.mapping.username.";
    private final BufferedWriter queries;
    private final BufferedReader replies;

    NameMappingParity(Process process) {
        queries = process.outputWriter(StandardCharsets.UTF_8);
        replies = process.inputReader(StandardCharsets.UTF_8);
    }

    JsonElement transform(JsonObject config, List<String> names, String locale) throws IOException {
        JsonObject query = new JsonObject(), snapshot = new JsonObject(), plugin = new JsonObject();
        snapshot.add("serviceConfig", config);
        plugin.addProperty("ranger.plugin.greenplum.supports.name.transformation", true);
        plugin.addProperty("ranger.cpp.name.case.locale", locale);
        query.add("snapshot", snapshot);
        query.add("pluginConfig", plugin);
        query.add("names", JSON.toJsonTree(names));
        return query(query);
    }

    JsonElement query(JsonObject query) throws IOException {
        queries.write(JavaJsonWriter.wire(JSON.toJson(query)));
        queries.newLine();
        queries.flush();
        return JsonParser.parseString(Objects.requireNonNull(replies.readLine(), "native mapper exited"));
    }

    static JsonObject rules(String separator, List<String> patterns) {
        JsonObject config = new JsonObject();
        config.addProperty(BASE + "handler", HANDLER);
        if (separator != null) config.addProperty("ranger.plugins.conf.mapping.regex.separator", separator);
        for (int i = 0; i < patterns.size(); i++)
            config.addProperty(BASE + "regex" + (i == 0 ? "" : "." + i), patterns.get(i));
        return config;
    }

    void rangerCases(Path source) throws IOException {
        var fixture = JsonParser.parseString(Files.readString(source)).getAsJsonObject().getAsJsonArray("regexCases");
        for (var element : fixture) {
            var row = element.getAsJsonObject();
            var patterns = new ArrayList<String>();
            row.getAsJsonArray("patterns").forEach(s -> patterns.add(s.getAsString()));
            String separator = row.has("separator") ? row.get("separator").getAsString() : null;
            String name = row.get("input").getAsString();
            RegEx oracle = new RegEx();
            oracle.init("name", patterns, separator);
            var actual = transform(rules(separator, patterns), List.of(name), "en");
            if (!actual.equals(JSON.toJsonTree(List.of(oracle.transform(name)))))
                throw new AssertionError(row.get("name") + ": " + actual);
        }
        System.out.printf("principal rules: %d real Ranger string comparisons%n", fixture.size());
    }

    void caseMappings() throws IOException {
        // Include all changing scalar mappings, then the contextual special-casing branches.
        var names = new ArrayList<String>();
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            if (cp >= 0xd800 && cp <= 0xdfff) continue;
            String value = Character.toString(cp);
            if (!value.equals(value.toLowerCase(Locale.ROOT)) || !value.equals(value.toUpperCase(Locale.ROOT)))
                names.add(value);
        }
        for (String p : List.of("A", "AΣ", "I", "J", "Į", "i", "j", "į", "Σ", "ß", "ì", "Í"))
            for (String c : List.of("́", "̇", "̣", "ͅ", "'", "1", "Σ", "😀", "", "\ud800", "\udfff"))
                for (String s : List.of("̇", "́", "A", "Σ", "")) names.add(p + c + s);
        int checks = 0;
        for (String tag : List.of("en", "az", "lt", "tr")) {
            Locale locale = Locale.forLanguageTag(tag);
            for (String mode : List.of("upper", "lower")) {
                var config = new JsonObject();
                config.addProperty("ranger.plugins.conf.ldap.username.caseconversion", mode);
                var nativeNames = transform(config, names, tag).getAsJsonArray();
                for (int i = 0; i < names.size(); i++) {
                    String original = names.get(i);
                    String expected = mode.equals("upper") ? original.toUpperCase(locale) : original.toLowerCase(locale);
                    if (!nativeNames.get(i).getAsString().equals(expected))
                        throw new AssertionError("case " + tag + " " + mode + " " + original + ": " + nativeNames.get(i) + " vs " + expected);
                    checks++;
                }
            }
        }
        System.out.printf("principal casing: %d JDK 17 string comparisons%n", checks);
    }

    void caseLocales() throws IOException {
        var samples = List.of("Alice", "Straße", "İIıi", "İ", "J́", "AΣ", "AΣB", "AΣ'B",
                              "AภาษาΣ", "AΣภาษาA", "AกΣ", "ภาษาไทยΣ", "Aก😀Σ", "РУСΣ", "あΣ", "A\ud800Σ");
        int checks = 0;
        var baselineWord = java.text.BreakIterator.getWordInstance(Locale.ROOT);
        for (Locale locale : Locale.getAvailableLocales()) {
            if (!baselineWord.equals(java.text.BreakIterator.getWordInstance(locale)) && !locale.getLanguage().equals("th"))
                throw new AssertionError("unaccounted JDK word iterator " + locale);
            checks += checkLocale(locale, samples);
        }
        var thaiNames = new ArrayList<String>();
        var parts = List.of("", "A", "Σ", "1", "'1", ".", "ภาษา", "ไทย", "ก", "ภาษาไทย", "ขาราชการ", "࿿",
                            "あ", "😀", "\ud800", "AΣ", "á", "\uFFFF");
        for (var a : parts) for (var b : parts) for (var c : parts) thaiNames.add(a+b+"Σ"+c);
        var rng = new Random(290117);
        for (int n = 0; n < 1800; n++) {
            var name = new StringBuilder("A");
            for (int i = 0; i < 10; i++)
                name.append(rng.nextBoolean() ? Character.toString(0xe00+rng.nextInt(128)) : parts.get(rng.nextInt(parts.size())));
            thaiNames.add(name+"Σ");
        }
        checks += checkLocale(Locale.forLanguageTag("th"), thaiNames);
        System.out.printf("principal locales: %d comparisons across %d JDK 17 locales and Thai dictionary contexts%n",
                          checks, Locale.getAvailableLocales().length);
    }

    int checkLocale(Locale locale, List<String> names) throws IOException {
        for (var mode : List.of("upper", "lower")) {
            var config = new JsonObject();
            config.addProperty("ranger.plugins.conf.ldap.username.caseconversion", mode);
            var result = transform(config, names, locale.toLanguageTag()).getAsJsonArray();
            for (int i = 0; i < names.size(); i++) {
                var name = names.get(i);
                var wanted = mode.equals("upper") ? name.toUpperCase(locale) : name.toLowerCase(locale);
                if (!result.get(i).getAsString().equals(wanted))
                    throw new AssertionError("locale " + locale + " " + mode + ": " + JavaJsonWriter.wire(JSON.toJson(name)) +
                                             " expected " + JavaJsonWriter.wire(JSON.toJson(wanted)) + " vs " + result.get(i));
            }
        }
        return names.size()*2;
    }

    // The full fixture is generated by Ranger RegEx. Keep implementation errors,
    // diagnosed features and exact matches separate in the coverage report.
    void corpus(Path file, String expectedField, String defaultReplacement, boolean postprocess, int size, int floor) throws IOException {
        corpus(file, expectedField, defaultReplacement, postprocess, size, floor, "cases");
    }

    void corpus(Path file, String expectedField, String defaultReplacement, boolean postprocess, int size, int floor, String caseKey) throws IOException {
        record Batch(String pattern, String replacement, List<String> rules) {}
        Map<Batch,List<JsonObject>> batches = new LinkedHashMap<>();
        try (var reader = new JsonReader(new InputStreamReader(new GZIPInputStream(Files.newInputStream(file)), StandardCharsets.UTF_8))) {
            if (reader.peek() == JsonToken.BEGIN_OBJECT) {
                reader.beginObject();
                while (reader.hasNext() && !reader.nextName().equals(caseKey)) reader.skipValue();
            }
            reader.beginArray();
            while (reader.hasNext()) {
                var row = JsonParser.parseReader(reader).getAsJsonObject();
                var chain = new ArrayList<String>();
                if (row.has("rules")) row.getAsJsonArray("rules").forEach(s -> chain.add(s.getAsString()));
                String pattern = chain.isEmpty() ? row.get("pattern").getAsString() : String.join(", ", chain);
                var batch = new Batch(pattern, row.has("replacement") ? row.get("replacement").getAsString() : defaultReplacement, chain);
                batches.computeIfAbsent(batch, b -> new ArrayList<>()).add(row);
            }
            reader.endArray();
        }
        int match = 0, rejected = 0, different = 0;
        var differences = new TreeMap<String,Integer>();
        var diagnostics = new TreeMap<String,Integer>();
        for (var entry : batches.entrySet()) {
            var key = entry.getKey();
            var names = entry.getValue().stream().map(t -> t.get("input").getAsString()).toList();
            String rule = "s~" + key.pattern() + "~" + key.replacement() + "~";
            var patterns = key.rules().isEmpty() ? (postprocess ? List.of(rule, "s~!~Z~") : List.of(rule)) : key.rules();
            var nativeResult = transform(rules("~", patterns), names, "en");
            for (int i = 0; i < names.size(); i++) {
                var actual = nativeResult.isJsonObject() ? nativeResult : nativeResult.getAsJsonArray().get(i);
                if (actual.isJsonObject()) {
                    if (!actual.getAsJsonObject().get("error").getAsString().startsWith("unsupported Java name-mapping pattern:"))
                        throw new AssertionError("unexpected mapper error " + key.pattern() + ": " + actual);
                    diagnostics.merge(key.pattern(), 1, Integer::sum);
                    rejected++;
                    continue;
                }
                var expected = new StringBuilder();
                for (var unit : entry.getValue().get(i).getAsJsonArray(expectedField)) expected.append((char)unit.getAsInt());
                if (actual.getAsString().contentEquals(expected)) match++;
                else {
                    if (differences.merge(key.pattern(), 1, Integer::sum) == 1)
                        System.out.printf("pattern mismatch %s: input %s replacement %s, expected %s, native %s%n",
                            key.pattern(), JSON.toJson(names.get(i)), key.replacement(), JSON.toJson(expected.toString()), actual);
                    different++;
                }
            }
        }
        System.out.printf("principal %s/%s: %d equal, %d diagnosed, %d different %s%n", file.getFileName(), caseKey, match, rejected, different, differences);
        if (Boolean.getBoolean("ranger.print.regex.diagnostics")) System.out.println("diagnosed patterns: " + diagnostics);
        if (match < floor || (size != 0 && match + rejected + different != size)) throw new AssertionError("native regex coverage regressed");
        if (different != 0) throw new AssertionError("incorrect effective principal strings: " + different);
    }

    void fixture(Path file) throws IOException {
        switch (file.getFileName().toString()) {
            case "patterns_generated.json.gz" -> corpus(file, "expectedUTF16", null, false, 315056, 315056);
            case "graphemes.json.gz" -> corpus(file, "expectedUTF16", "<$0>", false, 8749, 8749);
            case "backreferences.json.gz" -> {
                corpus(file, "mappedUTF16", null, true, 20516, 20516);
                var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
                var previous = logger.getLevel();
                try {
                    // JDK CIBackRef can fail with a bounds exception on supplementary text.
                    // Ranger catches it; the final strings on both sides are still compared.
                    logger.setLevel(ch.qos.logback.classic.Level.OFF);
                    compoundReferences();
                } finally { logger.setLevel(previous); }
            }
            case "lookbehind_cases.json.gz" -> {
                corpus(file, "mapped", null, true, 24624, 24624);
                compoundLookbehind();
            }
            case "lookbehind_windows.json" -> hashedFixture(file,62891);
            case "lookbehind_overflow.json" -> hashedFixture(file,14081);
            case "grapheme_boundaries.json" -> hashedFixture(file,87565);
            case "grapheme_groups.json" -> hashedFixture(file,75478);
            case "grapheme_nested.json" -> hashedFixture(file,553607);
            case "grapheme_loops.json" -> hashedFixture(file,408123);
            case "grapheme_empty_loops.json" -> hashedFixture(file,364830);
            case "grapheme_deterministic_empty.json" -> hashedFixture(file,276);
            case "grapheme_loop_captures.json" -> hashedFixture(file,1371);
            case "grapheme_special_atoms.json" -> hashedFixture(file,5368);
            case "grapheme_units.json" -> hashedFixture(file,10584);
            case "grapheme_behind.json" -> hashedFixture(file,18272);
            case "word_boundaries.json" -> hashedFixture(file,14240);
            case "empty_assertions.json.gz" -> corpus(file, "mapped", "<$0>", false, 7714, 7714);
            case "canonical_cases.json.gz" -> corpus(file, "mapped", "<$0>", false, 4872, 4872);
            case "surrogates.json.gz" -> {
                corpus(file, "output", null, false, 8320, 8320, "find");
                corpus(file, "output", null, false, 3120, 3120, "chains");
            }
            default -> throw new IllegalArgumentException("unknown native name comparison " + file);
        }
    }

    // Test combinations across the fixture families against a fresh Ranger RegEx.
    // Include isolated surrogates, which JDK captures and replaces as single chars.
    private void compoundReferences() throws IOException {
        var names = new ArrayList<String>(List.of("", "x", "aa", "aaz", "aAxx", "\ud800", "\udfff",
                "😀z", "z😀z", "😀😀x", "😀😀😀", "😀\ude00", "x😀\ude00", "aaaA!"));
        var alphabet = List.of("a", "A", "z", "x", "ß", "ẞ", "😀", "\udfff", "𐐀", "𐐨");
        var rng = new Random(290319);
        for (int i = 0; i < 160; i++) {
            var sample = new StringBuilder();
            for (int length = 2+rng.nextInt(8); length > 0; length--) sample.append(alphabet.get(rng.nextInt(alphabet.size())));
            names.add(sample.toString());
        }
        var patterns = List.of("(?iu)(?<g>.)(?:(.)\\2|\\k<g>)", "(?iu)(?=(?<g>.))\\k<g>z|.",
                "(?iu)(?:(.)(?:\\1)?)++\\1", "(?iu)(?:(.)(?=z)|([aé]))\\2",
                "(?iu)(?:(a)?(.))\\2\\1", "(?iu)(?:(.)\\1|(?:z)(.))++",
                "(?iu)(?<first>.)(?:(?<second>.)(?:\\k<first>|x)|\\k<first>)",
                "(?<g>.)(?i:\\k<g>)(?iu:\\k<g>)", "(?iu)(.)(?:(\\1){1,2}|x)\\1");
        for (String pattern : patterns) {
            int count = java.util.regex.Pattern.compile(pattern).matcher("").groupCount();
            var replacement = new StringJoiner("/", "<", ">");
            for (int i=0; i<=count; i++) replacement.add("$"+i);
            if (pattern.contains("(?<g>")) replacement.add("${g}");
            var chain = List.of("s~"+pattern+"~"+replacement+"~", "s~!~Z~");
            var original = new RegEx();
            original.init("principal",chain,"~");
            var actual = transform(rules("~",chain),names,"en").getAsJsonArray();
            for (int i=0; i<names.size(); i++) {
                String expected = original.transform(names.get(i));
                if (!actual.get(i).isJsonPrimitive() || !actual.get(i).getAsString().equals(expected))
                    throw new AssertionError(pattern+" / input "+JSON.toJson(names.get(i))+
                            " / native "+actual.get(i)+" / Ranger "+JSON.toJson(expected));
            }
        }
        System.out.printf("compound captured references: %d real Ranger string comparisons%n",patterns.size()*names.size());
    }

    // The Go corpus stores a checksum of JDK find spans, whole matches, first/all
    // substitutions and the returned Ranger principal. Verify it before using the
    // last UTF-16 field to check each native substitution.
    private void hashedFixture(Path file, int expectedCount) throws IOException {
        var fixture = JsonParser.parseString(Files.readString(file)).getAsJsonObject();
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        var level = logger.getLevel();
        logger.setLevel(ch.qos.logback.classic.Level.OFF);
        int equal = 0, rejected = 0, differences = 0;
        var differing = new TreeMap<String,Integer>();
        var diagnoses = new TreeMap<String,Integer>();
        try {
            var names = new ArrayList<String>();
            for (var hex : fixture.getAsJsonArray("inputs")) names.add(CompoundUTF16Oracle.input(hex.getAsString()));
            for (var item : fixture.getAsJsonArray("patterns")) {
                var row = item.getAsJsonObject();
                String source = row.get("source").getAsString();
                var pattern = java.util.regex.Pattern.compile(source);
                String replacement = pattern.matcher("").groupCount() == 0 ? "<$0>" : "<$0/$1>";
                var rules = List.of("s~"+source+"~"+replacement+"~");
                var mapper = new RegEx();
                mapper.init("user",rules,"~");
                var actual = transform(rules("~",rules),names,"en");
                var digest = java.security.MessageDigest.getInstance("SHA-256");
                for (int i = 0; i < names.size(); i++) {
                    var trace = CompoundUTF16Oracle.observeInput(pattern,names.get(i),replacement,mapper);
                    digest.update((trace+"\n").getBytes(StandardCharsets.US_ASCII));
                    var expected = trace.substring(trace.lastIndexOf('|')+1);
                    var value = actual.isJsonArray() ? actual.getAsJsonArray().get(i) : actual;
                    if (value.isJsonObject()) {
                        if (!value.getAsJsonObject().get("error").getAsString().startsWith("unsupported Java name-mapping pattern:"))
                            throw new AssertionError(value);
                        rejected++;
                        diagnoses.merge(source,1,Integer::sum);
                    } else if (CompoundUTF16Oracle.units(value.getAsString()).equals(expected)) equal++;
                    else {
                        differences++;
                        if (differing.merge(source,1,Integer::sum) == 1)
                            System.out.printf("principal mismatch %s on %s: JDK %s, native %s%n",source,
                                    CompoundUTF16Oracle.units(names.get(i)),expected,CompoundUTF16Oracle.units(value.getAsString()));
                    }
                }
                if (!HexFormat.of().formatHex(digest.digest()).equals(row.get("sha256").getAsString()))
                    throw new AssertionError("JDK fixture changed for "+source);
            }
            var controls = new LinkedHashMap<String,List<JsonObject>>();
            for (var value : fixture.getAsJsonArray("scalarControls")) {
                var row = value.getAsJsonObject();
                controls.computeIfAbsent(row.get("source").getAsString(),s -> new ArrayList<>()).add(row);
            }
            for (var entry : controls.entrySet()) {
                var inputs = entry.getValue().stream().map(t -> CompoundUTF16Oracle.input(t.get("input").getAsString())).toList();
                var cfg = rules("~",List.of("s~"+entry.getKey()+"~<$0>~"));
                var actual = transform(cfg,inputs,"en");
                for (int i = 0; i < inputs.size(); i++) {
                    var value = actual.isJsonArray() ? actual.getAsJsonArray().get(i) : actual;
                    if (value.isJsonObject()) {
                        if (!value.getAsJsonObject().get("error").getAsString().startsWith("unsupported Java name-mapping pattern:"))
                            throw new AssertionError(value);
                        rejected++;
                        diagnoses.merge(entry.getKey(),1,Integer::sum);
                    } else if (CompoundUTF16Oracle.units(value.getAsString()).equals(entry.getValue().get(i).get("output").getAsString())) equal++;
                    else {
                        differences++;
                        if (differing.merge(entry.getKey(),1,Integer::sum) == 1)
                            System.out.printf("scalar control mismatch %s on %s%n",entry.getKey(),CompoundUTF16Oracle.units(inputs.get(i)));
                    }
                }
            }
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        } finally {
            logger.setLevel(level);
        }
        System.out.printf("principal %s: %d equal, %d diagnosed, %d different %s%n",file.getFileName(),equal,rejected,differences,differing);
        if (Boolean.getBoolean("ranger.print.regex.diagnostics")) System.out.println("diagnosed patterns: "+diagnoses);
        int expected = fixture.getAsJsonArray("patterns").size() * fixture.getAsJsonArray("inputs").size()
                       + fixture.getAsJsonArray("scalarControls").size();
        if (equal != expected || expected != expectedCount || differences != 0 || rejected != 0)
            throw new AssertionError("native hashed regex fixture did not match in full: "+file);
    }

    // Variables captured by an assertion may survive a failed consuming suffix
    // and be read from a different branch during Matcher.find().
    private void compoundLookbehind() throws IOException {
        // CIBackRef can advance beyond the last UTF-16 unit. Ranger logs and returns the
        // current principal. Keep checking that return value while silencing its expected trace.
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        var level = logger.getLevel();
        logger.setLevel(ch.qos.logback.classic.Level.OFF);
        try {
            runCompoundLookbehind();
        } finally {
            logger.setLevel(level);
        }
    }

    private void runCompoundLookbehind() throws IOException {
        var names = new ArrayList<String>(List.of("", "aba", "aabc", "aaaba", "bbaa", "aacb!", "xé",
                "éx", "😀a", "😀a😀", "😀\ude00", "\ud800", "\udfff", "a\nb", "𐐀𐐨"));
        var alphabet = List.of("a","A","b","c","x","!","é","́","😀","\ude00");
        var random = new Random(290326);
        for (int i = 0; i < 65; i++) {
            var sample = new StringBuilder();
            for (int n = 2+random.nextInt(10); n > 0; n--) sample.append(alphabet.get(random.nextInt(alphabet.size())));
            names.add(sample.toString());
        }
        int equal = 0, rejected = 0, differences = 0;
        var differing = new TreeMap<String,Integer>();
        for (String body : List.of("(a+)","(a)?","(a){1,2}","(a)*","(a)++","(a?.)","(a(b)?)","(?=(a+))a",
                "((?:a|b)?)","((a)?b)","(aa|ab)","(a?)a?","([ab])+","(.)","(.{1,2})","(😀|a)")) {
            for (String sign : List.of("=","!")) {
                String assertRe = "(?<"+sign+body+")";
                for (String expression : List.of(assertRe+"b|a", assertRe+"b(?!x)|x", "(?:"+assertRe+"x|b)\\1",
                        assertRe+"b(?<=([ab]))a", "(?:"+assertRe+"(?=b)x|a)", assertRe+"a(?i:\\1)")) {
                    int count = java.util.regex.Pattern.compile(expression).matcher("").groupCount();
                    var replacement = new StringJoiner("/","<",">");
                    for (int i = 0; i <= count; i++) replacement.add("$"+i);
                    var rules = List.of("s~"+expression+"~"+replacement+"~", "s~!~Z~");
                    var original = new RegEx();
                    original.init("principal",rules,"~");
                    var actual = transform(rules("~",rules),names,"en");
                    for (int i = 0; i < names.size(); i++) {
                        var result = actual.isJsonArray() ? actual.getAsJsonArray().get(i) : actual;
                        if (result.isJsonObject()) {
                            if (!result.getAsJsonObject().get("error").getAsString().startsWith("unsupported Java name-mapping pattern:"))
                                throw new AssertionError(result);
                            rejected++;
                            continue;
                        }
                        var expected = original.transform(names.get(i));
                        if (result.getAsString().equals(expected)) equal++;
                        else {
                            differences++;
                            if (differing.merge(expression,1,Integer::sum) == 1)
                                System.out.printf("lookbehind mismatch %s on %s: Java %s, native %s%n",expression,
                                        JavaJsonWriter.wire(JSON.toJson(names.get(i))),JavaJsonWriter.wire(JSON.toJson(expected)),
                                        JavaJsonWriter.wire(JSON.toJson(result)));
                        }
                    }
                }
            }
        }
        System.out.printf("compound lookbehind: %d equal, %d diagnosed, %d different %s%n",equal,rejected,differences,differing);
        if (differences != 0 || equal != 15360) throw new AssertionError("compound lookbehind parity regressed");
    }

    public static void main(String[] args) throws Exception {
        var proc = new ProcessBuilder(args[0]).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            var runner = new NameMappingParity(proc);
            if (args.length >= 3 && (args[1].equals("--lookbehind") || args[1].equals("--corpus"))) {
                for (int i = 2; i < args.length; i++) runner.fixture(Path.of(args[i]));
                runner.queries.close();
                if (proc.waitFor() != 0) throw new IOException("native name mapper probe failed");
                return;
            }
            runner.rangerCases(Path.of(args[1]));
            runner.caseMappings();
            runner.caseLocales();
            for (int i = 2; i < args.length; i++) runner.fixture(Path.of(args[i]));
            runner.queries.close();
            if (proc.waitFor() != 0) throw new IOException("native name mapper probe failed");
        } finally { proc.destroyForcibly(); }
    }
}
