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
            case "graphemes.json.gz" -> corpus(file, "expectedUTF16", "<$0>", false, 8749, 8625);
            case "backreferences.json.gz" -> corpus(file, "mappedUTF16", null, true, 20516, 16394);
            case "lookbehind_cases.json.gz" -> corpus(file, "mapped", null, true, 24624, 10176);
            case "empty_assertions.json.gz" -> corpus(file, "mapped", "<$0>", false, 7714, 0);
            case "canonical_cases.json.gz" -> corpus(file, "mapped", "<$0>", false, 0, 0);
            case "surrogates.json.gz" -> {
                corpus(file, "output", null, false, 8320, 0, "find");
                corpus(file, "output", null, false, 3120, 0, "chains");
            }
            default -> throw new IllegalArgumentException("unknown native name comparison " + file);
        }
    }

    public static void main(String[] args) throws Exception {
        var proc = new ProcessBuilder(args[0]).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            var runner = new NameMappingParity(proc);
            if (args.length == 3 && (args[1].equals("--lookbehind") || args[1].equals("--corpus"))) {
                runner.fixture(Path.of(args[2]));
                runner.queries.close();
                if (proc.waitFor() != 0) throw new IOException("native name mapper probe failed");
                return;
            }
            runner.rangerCases(Path.of(args[1]));
            runner.caseMappings();
            for (int i = 2; i < args.length; i++) runner.fixture(Path.of(args[i]));
            runner.queries.close();
            if (proc.waitFor() != 0) throw new IOException("native name mapper probe failed");
        } finally { proc.destroyForcibly(); }
    }
}
