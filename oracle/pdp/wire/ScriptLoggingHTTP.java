import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.AppenderBase;
import com.google.gson.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator;
import org.slf4j.LoggerFactory;

/** Compare the real Jersey authorization responses and the SLF4J events emitted by policy calls. */
public final class ScriptLoggingHTTP {
    private static final Gson JSON = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();
    private static final String CATEGORY = RangerRequestScriptEvaluator.class.getName();
    private static final Pattern ID = Pattern.compile("(org\\.mozilla\\.javascript\\.(?:NativeArray|NativeBoolean|NativeDate|JSFunction))@[0-9a-f]+");

    public static void main(String[] args) throws Exception {
        boolean record = "record".equals(args[0]);
        if (!record && !"verify".equals(args[0])) throw new IllegalArgumentException("verify or record required");
        Path fixture = Path.of(args[1]);
        Path output = Files.createDirectories(Path.of(args[2]));
        String locale = Locale.getDefault().toLanguageTag();
        Path eventFile = fixture.resolve("events."+locale+".json");
        var logger = (Logger) LoggerFactory.getLogger(CATEGORY);
        Level previous = logger.getLevel();
        JsonArray events = new JsonArray();
        var identities = new LinkedHashMap<String,Integer>();
        var observer = new AppenderBase<ILoggingEvent>() {
            @Override protected void append(ILoggingEvent event) {
                var stack = event.getCallerData();
                for (int i = 0; i + 1 < stack.length; i++) {
                    var caller = stack[i];
                    if (!CATEGORY.equals(caller.getClassName()) || !Set.of("logDebug", "logInfo", "logWarn", "logError", "logFatal").contains(caller.getMethodName())) continue;
                    // getCurrentTag also calls logDebug inside the evaluator's Java prelude.
                    if (CATEGORY.equals(stack[i+1].getClassName())) return;
                    String message = event.getFormattedMessage();
                    var matcher = ID.matcher(message);
                    if (matcher.matches()) {
                        int id = identities.computeIfAbsent(message, k -> identities.size()+1);
                        message = matcher.group(1)+"@"+id;
                    }
                    JsonObject row = new JsonObject();
                    row.addProperty("level", event.getLevel().toString());
                    row.addProperty("message", message);
                    events.add(row);
                    return;
                }
            }
        };
        observer.setContext(logger.getLoggerContext());
        observer.start();
        logger.addAppender(observer);
        logger.setLevel(Level.DEBUG);
        Path http = fixture.resolve("http.json"), responses = output.resolve("responses.json");
        try {
            EmbeddedHttpOracle.main(new String[]{http.toString(), fixture.resolve("policies.json").toString(), responses.toString()});
        } finally {
            logger.setLevel(previous);
            logger.detachAppender(observer);
            observer.stop();
        }
        var cases = read(http).getAsJsonObject().getAsJsonArray("cases");
        var actual = read(responses).getAsJsonArray();
        if (actual.size()!=cases.size() || events.isEmpty()) throw new AssertionError("empty or incomplete script observations");
        if (record) {
            for (int i=0; i<cases.size(); i++) {
                JsonObject expected = new JsonObject(), row = actual.get(i).getAsJsonObject();
                for (String key:List.of("status","contentType","json","metrics")) expected.add(key,row.get(key));
                cases.get(i).getAsJsonObject().add("expected",expected);
            }
            JsonObject suite = new JsonObject();
            suite.add("cases",cases);
            if ("en-US".equals(locale)) Files.writeString(http, JSON.toJson(suite)+"\n");
            Files.writeString(eventFile, JSON.toJson(events)+"\n");
        } else if (!read(eventFile).equals(events)) {
            throw new AssertionError("Ranger script logs differ: "+events);
        }
        System.out.println("RANGER_SCRIPT_LOGS "+locale+" "+cases.size()+" HTTP, "+events.size()+" messages");
    }

    private static JsonElement read(Path file) throws Exception {
        return JsonParser.parseString(Files.readString(file));
    }
}
