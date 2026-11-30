import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.zip.GZIPInputStream;

/** Verify the same policy decisions after the authorizer is closed and only
 * its durable policy cache is available. Use a fresh JVM for each locale. */
public final class FunctionSyntaxCacheHTTP {
    public static void main(String[] args) throws Exception {
        Path suite = Path.of(args[0]);
        String locale = Locale.getDefault().toLanguageTag();
        Path results = Files.createDirectories(Path.of(args[1]).resolve(locale));
        JsonObject snapshot = JsonParser.parseString(Files.readString(suite.resolve("policies.json"))).getAsJsonObject();
        if (args.length == 3 && args[2].equals("http.json")) {
            JsonObject cases = JsonParser.parseString(Files.readString(suite.resolve("http.json"))).getAsJsonObject();
            run(cases, snapshot, results, (phase, observed) ->
                System.out.println("RANGER_CACHE_HTTP "+phase+" "+observed.size()+" responses"));
            return;
        }
        JsonObject fixture;
        try (var in = new GZIPInputStream(Files.newInputStream(suite.resolve("http.json.gz")));
             var reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            fixture = JsonParser.parseReader(reader).getAsJsonObject();
        }
        JsonObject contrast = JsonParser.parseString(Files.readString(suite.resolve("locale-contrast.json"))).getAsJsonObject();
        addLocaleControl(fixture, snapshot, contrast);
        run(fixture, snapshot, results, (phase, observed) -> {
            int count = fixture.getAsJsonArray("cases").size();
            String actual = observed.get(count-1).getAsJsonObject().getAsJsonObject("json").get("decision").getAsString();
            String expected = contrast.getAsJsonObject("decisions").get(locale).getAsString();
            if (!actual.equals(expected))
                throw new AssertionError(locale + " " + phase + ": locale decision " + actual + " != " + expected);
            System.out.println("RHINO_SYNTAX_CACHE_HTTP locale=" + locale + " phase=" + phase
                    + " responses=" + count + " localizedDecision=" + actual);
        });
    }

    static void run(JsonObject fixture, JsonObject snapshot, Path results, BiConsumer<String,JsonArray> check) throws Exception {
        Path policies = results.resolve("policies.json"), requests = results.resolve("http.json");
        Files.writeString(requests, fixture.toString());
        byte[] doc = snapshot.toString().getBytes(StandardCharsets.UTF_8);
        Files.write(policies, doc);

        AtomicBoolean restart = new AtomicBoolean();
        AtomicInteger delivered = new AtomicInteger(), unchanged = new AtomicInteger();
        HttpServer admin = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        admin.createContext("/", exchange -> {
            try (exchange) {
                if (exchange.getRequestURI().getPath().endsWith("/policies/download/gpdb_dev")) {
                    if (!restart.get()) {
                        delivered.incrementAndGet();
                        exchange.getResponseHeaders().set("Content-Type", "application/json");
                        exchange.sendResponseHeaders(200, doc.length);
                        exchange.getResponseBody().write(doc);
                        return;
                    }
                    unchanged.incrementAndGet();
                }
                exchange.sendResponseHeaders(304, -1);
            }
        });
        admin.start();
        try {
            Path cache = Files.createTempDirectory("function-syntax-cache");
            Properties props = new Properties();
            props.setProperty("ranger.authz.default.policy.cache.dir", cache.toString());
            props.setProperty("ranger.authz.default.policy.source.impl", "org.apache.ranger.admin.client.RangerAdminRESTClient");
            props.setProperty("ranger.authz.default.policy.rest.url", "http://127.0.0.1:" + admin.getAddress().getPort());
            Path config = results.resolve("ranger.properties");
            try (var out = Files.newOutputStream(config)) { props.store(out, null); }
            int count = fixture.getAsJsonArray("cases").size();
            for (String phase : new String[]{"fresh", "restore"}) {
                Path output = results.resolve(phase + ".json");
                EmbeddedHttpOracle.main(new String[]{requests.toString(), policies.toString(), output.toString(), config.toString()});
                var observed = JsonParser.parseString(Files.readString(output)).getAsJsonArray();
                if (observed.size() != count) throw new AssertionError("HTTP response count " + observed.size() + " != " + count);
                check.accept(phase, observed);
                if (!restart.get()) {
                    if (delivered.get() == 0 || !containsSnapshot(cache, snapshot.getAsJsonArray("policies").size()))
                        throw new AssertionError("policy cache not seeded with this snapshot");
                    restart.set(true);
                } else if (unchanged.get() == 0) {
                    throw new AssertionError("restored authorizer did not poll the unchanged policy source");
                }
            }
        } finally { admin.stop(0); }
    }

    private static boolean containsSnapshot(Path cache, int count) throws Exception {
        try (var paths = Files.list(cache)) {
            for (Path path : paths.filter(p -> p.toString().endsWith(".json")).toList()) {
                var doc = JsonParser.parseString(Files.readString(path)).getAsJsonObject();
                if (doc.has("policies") && doc.getAsJsonArray("policies").size() == count) return true;
            }
        }
        return false;
    }

    private static void addLocaleControl(JsonObject fixture, JsonObject snapshot, JsonObject contrast) {
        String name = "locale-message";
        JsonArray policies = snapshot.getAsJsonArray("policies");
        var policy = policies.get(0).getAsJsonObject().deepCopy();
        policy.addProperty("id", 94999);
        policy.addProperty("name", name);
        policy.getAsJsonObject("resources").getAsJsonObject("database").getAsJsonArray("values").set(0, new JsonPrimitive(name));
        policy.getAsJsonArray("policyItems").get(0).getAsJsonObject().getAsJsonArray("conditions").get(0)
              .getAsJsonObject().getAsJsonArray("values").set(0, contrast.get("script"));
        policies.add(policy);
        JsonArray cases = fixture.getAsJsonArray("cases");
        var request = cases.get(0).getAsJsonObject().deepCopy();
        var body = JsonParser.parseString(request.get("body").getAsString()).getAsJsonObject();
        body.addProperty("requestId", name);
        body.getAsJsonObject("access").getAsJsonObject("resource").addProperty("name", "database:" + name);
        request.addProperty("name", name);
        request.addProperty("body", body.toString());
        // The control's JSON decision is checked against its JVM locale after the HTTP call.
        request.getAsJsonObject("expected").remove("json");
        cases.add(request);
    }
}
