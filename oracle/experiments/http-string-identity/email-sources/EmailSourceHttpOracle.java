import com.google.gson.*;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.pdp.RangerPdpStats;
import org.apache.ranger.pdp.config.*;
import org.apache.ranger.pdp.rest.RangerPdpApplication;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;
import org.glassfish.jersey.servlet.ServletContainer;

/** Research adapter derived from oracle/pdp/wire/EmbeddedHttpOracle.java.
 * Only fixture properties and a genuine seed/restart step are added.
 * Authorization, resource registration, request binding and responses are unchanged.
 */
public final class EmailSourceHttpOracle {
  private static final Gson JSON =
      new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
  private static final Pattern TITLE = Pattern.compile("<title>([^<]*)</title>");

  public static void main(String[] args) throws Exception {
    run(args, (authorizer, test) -> {});
  }

  interface BeforeRequest {
    void apply(RangerEmbeddedAuthorizer authorizer, JsonObject test) throws Exception;
  }

  static void run(String[] args, BeforeRequest beforeRequest) throws Exception {
    JsonObject fixture = JSON.fromJson(Files.readString(Path.of(args[0])), JsonObject.class);
    Path resources = Path.of("/oracle/resources/pdp-corners");
    Files.createDirectories(resources);
    Files.copy(
        Path.of(args[1]), resources.resolve("gpdb_dev.json"), StandardCopyOption.REPLACE_EXISTING);
    for (String suffix : List.of("_tag", "_roles", "_userstore"))
      Files.writeString(
          resources.resolve("gpdb_dev" + suffix + ".json"), "{\"serviceName\":\"gpdb_dev\"}");
    for (var entry : Map.of("rolesFile", "_roles", "userStoreFile", "_userstore").entrySet()) {
      if (fixture.has(entry.getKey())) {
        Path document = Path.of(args[0]).resolveSibling(fixture.get(entry.getKey()).getAsString());
        Files.copy(
            document,
            resources.resolve("gpdb_dev" + entry.getValue() + ".json"),
            StandardCopyOption.REPLACE_EXISTING);
      }
    }
    Properties props = new Properties();
    props.setProperty("ranger.authz.init.services", "gpdb_dev");
    props.setProperty("ranger.authz.service.gpdb_dev.servicetype", "greenplum");
    props.setProperty(
        "ranger.authz.default.policy.source.impl",
        "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
    props.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/pdp-corners");
    props.setProperty("ranger.authz.audit.is.enabled", "false");
    props.setProperty(
        "ranger.authz.default.policy.cache.dir",
        Files.createTempDirectory("corner-cache").toString());
    if (fixture.has("nameTransformation")) {
      props.setProperty(
          "ranger.authz.default.supports.name.transformation",
          fixture.get("nameTransformation").getAsString());
    }
    for (var option : Map.of("useRangerGroups", "use.rangerGroups",
                             "convertEmailToUsername", "convert.emailToUser").entrySet()) {
      if (fixture.has(option.getKey())) {
        props.setProperty("ranger.authz.default." + option.getValue(), fixture.get(option.getKey()).getAsString());
      }
    }
    if (fixture.has("properties")) {
      for (var entry : fixture.getAsJsonObject("properties").entrySet())
        props.setProperty(entry.getKey(), entry.getValue().getAsString());
    }
    if (fixture.has("restoreFromCache") && fixture.get("restoreFromCache").getAsBoolean()) {
      var seed = new RangerEmbeddedAuthorizer(props);
      try { seed.init(); } finally { seed.close(); }
      EmailSourceProfiles.recordCache(props.getProperty("ranger.authz.default.policy.cache.dir"), Path.of(args[2]).getParent());
      EmailSourceProfiles.afterSeed();
      if (fixture.get("mode").getAsString().equals("embedded"))
        props.setProperty("ranger.authz.default.policy.source.impl", EmailSourceProfiles.CachedSource.class.getName());
    }
    RangerEmbeddedAuthorizer authorizer = new RangerEmbeddedAuthorizer(props);
    System.setProperty("ranger.pdp.service.gpdb_dev.delegation.users", "delegate");
    RangerPdpStats stats = new RangerPdpStats();
    Tomcat tomcat = new Tomcat();
    tomcat.setBaseDir(Files.createTempDirectory("ranger-pdp-corner-http").toString());
    tomcat.setPort(0);
    tomcat.getConnector().setProperty("address", "127.0.0.1");
    Context context =
        tomcat.addContext("", Files.createTempDirectory("ranger-pdp-corner-root").toString());
    context
        .getServletContext()
        .setAttribute(RangerPdpConstants.SERVLET_CTX_ATTR_RUNTIME_STATE, stats);
    FilterDef filter = new FilterDef();
    filter.setFilterName("fixture-caller");
    filter.setFilter(
        new Filter() {
          public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
              throws IOException, ServletException {
            String caller = ((HttpServletRequest) req).getHeader("X-Probe-Caller");
            req.setAttribute(
                RangerPdpConstants.ATTR_AUTHENTICATED_USER, caller == null ? "alice" : caller);
            chain.doFilter(req, res);
          }
        });
    context.addFilterDef(filter);
    FilterMap mapping = new FilterMap();
    mapping.setFilterName(filter.getFilterName());
    mapping.addURLPattern("/authz/*");
    context.addFilterMap(mapping);
    Tomcat.addServlet(
            context,
            "ranger-pdp",
            new ServletContainer(new RangerPdpApplication(authorizer, new RangerPdpConfig())))
        .setLoadOnStartup(1);
    context.addServletMappingDecoded("/authz/*", "ranger-pdp");
    JsonArray observations = new JsonArray();
    try {
      authorizer.init();
      tomcat.start();
      HttpClient client =
          HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
      int port = tomcat.getConnector().getLocalPort();
      for (JsonElement element : fixture.getAsJsonArray("cases")) {
        JsonObject test = element.getAsJsonObject();
        beforeRequest.apply(authorizer, test);
        long[] before = counters(stats);
        HttpRequest.Builder request =
            HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + port + test.get("path").getAsString()))
                .header("Content-Type", "application/json");
        if (test.has("caller")) request.header("X-Probe-Caller", test.get("caller").getAsString());
        HttpResponse<String> response =
            client.send(
                request
                    .POST(HttpRequest.BodyPublishers.ofString(test.get("body").getAsString()))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
        JsonObject row = new JsonObject();
        row.add("name", test.get("name"));
        row.addProperty("status", response.statusCode());
        String type = response.headers().firstValue("Content-Type").orElse("");
        row.addProperty("contentType", type);
        row.addProperty("rawBody", response.body());
        long[] after = counters(stats);
        JsonObject metrics = new JsonObject();
        String[] names = {"requests", "success", "badRequest", "serverError", "authFailure"};
        for (int i = 0; i < names.length; i++) metrics.addProperty(names[i], after[i] - before[i]);
        row.add("metrics", metrics);
        if (type.startsWith("application/json")) {
          try {
            row.add("json", JsonParser.parseString(response.body()));
          } catch (Exception error) {
            row.addProperty("invalidJSON", true);
          }
        } else if (type.startsWith("text/html")) {
          var matcher = TITLE.matcher(response.body());
          if (matcher.find()) row.addProperty("title", matcher.group(1));
        }
        JsonObject expected = test.getAsJsonObject("expected");
        if (expected.has("requestIdUnits")) {
          JsonElement body = row.remove("json");
          if (type.startsWith("application/json") && (body == null || !body.isJsonObject())) {
            throw new AssertionError(test.get("name") + " invalid JSON response");
          }
          JsonElement id = JsonNull.INSTANCE;
          if (expected.has("decision") && body != null && body.isJsonObject()) {
            row.add("decision", body.getAsJsonObject().get("decision"));
          }
          if (body != null && body.isJsonObject() && body.getAsJsonObject().has("requestId")) {
            String value = body.getAsJsonObject().remove("requestId").getAsString();
            JsonArray units = new JsonArray();
            value.chars().forEach(unit -> units.add(unit));
            id = units;
          }
          // rawBody retains Jackson's actual escapes. Write only numeric units
          // from the decoded ID to prevent loss through UTF-8 serialization.
          row.add("requestIdUnits", id);
          if (containsRequestId(body)) {
            throw new AssertionError(test.get("name") + " nested requestId");
          }
          if (expected.has("absentText")
              && response.body().contains(expected.get("absentText").getAsString())) {
            throw new AssertionError(test.get("name") + " unexpected reflected text");
          }
        }
        for (String field :
            List.of("status", "contentType", "metrics", "json", "decision", "requestIdUnits")) {
          if (expected.has(field) && !expected.get(field).equals(row.get(field))) {
            throw new AssertionError(
                test.get("name")
                    + " "
                    + field
                    + ": expected "
                    + expected.get(field)
                    + ", Java observed "
                    + row.get(field));
          }
        }
        if (expected.has("body") && !expected.get("body").getAsString().equals(response.body())) {
          throw new AssertionError(
              test.get("name")
                  + " body: expected "
                  + expected.get("body")
                  + ", Java observed "
                  + response.body());
        }
        observations.add(row);
      }
    } finally {
      tomcat.stop();
      tomcat.destroy();
      authorizer.close();
      System.clearProperty("ranger.pdp.service.gpdb_dev.delegation.users");
    }
    Files.writeString(Path.of(args[2]), transportJSON(observations) + "\n");
    System.out.println("REAL_EMBEDDED_HTTP " + observations.size() + " observations");
  }

  // Gson keeps unpaired Java chars in the diagnostic observation tree. Escape
  // those units before writing UTF-8 so distinct ACL principal keys survive.
  private static String transportJSON(JsonElement element) {
    String value = JSON.toJson(element);
    StringBuilder out = new StringBuilder(value.length());
    value.codePoints().forEach(cp -> {
      if (cp >= 0xd800 && cp <= 0xdfff) out.append(String.format("\\u%04x", cp));
      else out.appendCodePoint(cp);
    });
    return out.toString();
  }

  private static boolean containsRequestId(JsonElement value) {
    if (value == null) return false;
    if (value.isJsonObject()) {
      for (var field : value.getAsJsonObject().entrySet()) {
        if (field.getKey().equals("requestId") || containsRequestId(field.getValue())) return true;
      }
    } else if (value.isJsonArray()) {
      for (var entry : value.getAsJsonArray()) if (containsRequestId(entry)) return true;
    }
    return false;
  }

  private static long[] counters(RangerPdpStats stats) {
    return new long[] {
      stats.getTotalRequests(),
      stats.getTotalAuthzSuccess(),
      stats.getTotalAuthzBadRequest(),
      stats.getTotalAuthzErrors(),
      stats.getTotalAuthFailures()
    };
  }
}
