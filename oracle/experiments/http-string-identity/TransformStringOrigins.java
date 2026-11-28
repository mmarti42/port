import com.google.gson.*;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import org.slf4j.LoggerFactory;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.GZIPInputStream;

/** Observes allocations in the original Ranger RegEx, including no-op changes. */
public final class TransformStringOrigins {
    private static final Gson JSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    public static void main(String[] args) throws Exception {
        Path corpusPath = Path.of(args[0]);
        JsonObject corpus;
        try (Reader input = new InputStreamReader(new GZIPInputStream(Files.newInputStream(corpusPath)), java.nio.charset.StandardCharsets.UTF_8)) {
            corpus = JsonParser.parseReader(input).getAsJsonObject();
        }
        Logger logger = (Logger) LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        Level saved = logger.getLevel();
        JsonObject result = new JsonObject();
        try {
            logger.setLevel(Level.OFF);
            result.addProperty("javaVersion", System.getProperty("java.runtime.version"));
            result.addProperty("sourceSHA256", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(corpusPath))));
            JsonArray cases = corpus.getAsJsonArray("cases");
            byte[] sameReference = new byte[(cases.size() + 7) / 8];
            Map<String, RegEx> compiled = new HashMap<>();
            int same = 0;
            for (int i = 0; i < cases.size(); i++) {
                JsonObject row = cases.get(i).getAsJsonObject();
                String input = row.get("input").getAsString();
                // UTF8StreamJsonParser returns the canonical empty String.
                input = input.isEmpty() ? "" : new String(input);
                String rule = "s~" + row.get("pattern").getAsString() + "~" + row.get("replacement").getAsString() + "~";
                RegEx mapper = compiled.computeIfAbsent(rule, TransformStringOrigins::compile);
                if (mapper.transform(input) == input) {
                    sameReference[i / 8] |= 1 << (i % 8);
                    same++;
                }
            }
            result.addProperty("cases", cases.size());
            result.addProperty("sameReference", same);
            result.addProperty("freshReference", cases.size() - same);
            result.addProperty("sameReferenceBits", Base64.getEncoder().encodeToString(sameReference));
            JsonArray focused = new JsonArray();
            for (String pattern : List.of("", "^", "\\B", "\\b", "\\b{g}", "\\X", "(?c)é", "(?c).", "(?<=(.))x", "(?<=^(.a?))x$", "a", "z")) {
                for (String input : List.of("", "a", "true", "😀x", "e\u0301😀")) {
                    for (String replacement : List.of("", "$0", "$1", "X", "$")) {
                        JsonObject row = new JsonObject();
                        row.addProperty("pattern", pattern);
                        row.addProperty("input", input);
                        row.addProperty("replacement", replacement);
                        String mapped = compile("s~" + pattern + "~" + replacement + "~").transform(input);
                        row.addProperty("sameReference", mapped == input);
                        JsonArray units = new JsonArray();
                        for (int j = 0; j < mapped.length(); j++) units.add((int) mapped.charAt(j));
                        row.add("expectedUTF16", units);
                        focused.add(row);
                    }
                }
            }
            result.add("focused", focused);
        } finally {
            logger.setLevel(saved);
        }
        Files.writeString(Path.of(args[1]), JSON.toJson(result) + "\n");
        System.out.println("TRANSFORM_STRING_ORIGINS " + result.get("cases") + " + " + result.getAsJsonArray("focused").size());
    }

    private static RegEx compile(String source) {
        RegEx mapper = new RegEx();
        mapper.init("name", List.of(source), "~");
        return mapper;
    }
}
