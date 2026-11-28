package org.apache.ranger.pdp.wire;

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
import org.apache.ranger.authz.api.*;
import org.apache.ranger.authz.model.*;
import org.apache.ranger.pdp.RangerPdpStats;
import org.apache.ranger.pdp.config.*;
import org.apache.ranger.pdp.rest.RangerPdpApplication;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;
import org.glassfish.jersey.servlet.ServletContainer;

/** Real Ranger REST resource/Jersey/Tomcat, with no Ranger Admin or SQL. */
public final class HttpProtocolOracle {
  private static final Gson JSON =
      new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
  private static final Pattern TITLE = Pattern.compile("<title>([^<]*)</title>");

  private static final class Authorizer extends RangerAuthorizer {
    Authorizer() {
      super(new Properties());
    }

    public void init() {}

    public void close() {}

    public RangerAuthzResult authorize(RangerAuthzRequest r) throws RangerAuthzException {
      validateRequest(r);
      return new RangerAuthzResult(null, RangerAuthzResult.AccessDecision.ALLOW);
    }

    public RangerMultiAuthzResult authorize(RangerMultiAuthzRequest r) throws RangerAuthzException {
      validateRequest(r);
      return new RangerMultiAuthzResult(null, RangerAuthzResult.AccessDecision.ALLOW);
    }

    public RangerResourcePermissions getResourcePermissions(RangerResourcePermissionsRequest r)
        throws RangerAuthzException {
      validateRequest(r);
      return new RangerResourcePermissions();
    }
  }

  public static void main(String[] args) throws Exception {
    System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
    Path fixturePath = Path.of(args[0]);
    JsonObject fixture = JSON.fromJson(Files.readString(fixturePath), JsonObject.class);
    boolean generate = args.length > 2 && args[2].equals("--generate");
    System.setProperty("ranger.pdp.service.gp.delegation.users", "delegate");
    RangerPdpStats stats = new RangerPdpStats();
    Tomcat tomcat = new Tomcat();
    tomcat.setBaseDir(Files.createTempDirectory("ranger-pdp-http").toString());
    tomcat.setPort(0);
    tomcat.getConnector().setProperty("address", "127.0.0.1");
    Context context =
        tomcat.addContext("", Files.createTempDirectory("ranger-pdp-http-docroot").toString());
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
            new ServletContainer(new RangerPdpApplication(new Authorizer(), new RangerPdpConfig())))
        .setLoadOnStartup(1);
    context.addServletMappingDecoded("/authz/*", "ranger-pdp");
    JsonArray observations = new JsonArray();
    List<String> differences = new ArrayList<>();
    try {
      tomcat.start();
      HttpClient client =
          HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
      int port = tomcat.getConnector().getLocalPort();
      for (JsonElement element : fixture.getAsJsonArray("cases")) {
        JsonObject test = element.getAsJsonObject();
        String method = test.get("method").getAsString();
        HttpRequest.Builder request =
            HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + port + test.get("path").getAsString()));
        for (var header : test.getAsJsonObject("headers").entrySet())
          for (JsonElement value : header.getValue().getAsJsonArray())
            request.header(header.getKey(), value.getAsString());
        if (test.has("caller")) request.header("X-Probe-Caller", test.get("caller").getAsString());
        long before = stats.getTotalRequests();
        HttpResponse<String> response =
            client.send(
                request
                    .method(
                        method, HttpRequest.BodyPublishers.ofString(test.get("body").getAsString()))
                    .build(),
                HttpResponse.BodyHandlers.ofString());
        JsonObject actual = describe(response, stats.getTotalRequests() != before, method);
        JsonObject row = new JsonObject();
        row.add("name", test.get("name"));
        row.add("observed", actual);
        row.addProperty("body", response.body());
        observations.add(row);
        if (generate) test.add("expected", actual);
        else if (!actual.equals(test.getAsJsonObject("expected")))
          differences.add(
              test.get("name")
                  + ": expected "
                  + test.get("expected")
                  + ", Java observed "
                  + actual);
      }
    } finally {
      tomcat.stop();
      tomcat.destroy();
      System.clearProperty("ranger.pdp.service.gp.delegation.users");
    }
    Files.createDirectories(Path.of(args[1]).getParent());
    Files.writeString(Path.of(args[1]), JSON.toJson(observations));
    if (generate) Files.writeString(fixturePath, JSON.toJson(fixture) + "\n");
    if (!differences.isEmpty()) throw new AssertionError(String.join("\n", differences));
    System.out.println(
        "PDP_HTTP_PROTOCOL " + observations.size() + " real HTTP observations passed");
  }

  private static JsonObject describe(
      HttpResponse<String> response, boolean invoked, String method) {
    JsonObject result = new JsonObject();
    result.addProperty("status", response.statusCode());
    result.addProperty("contentType", response.headers().firstValue("Content-Type").orElse(""));
    result.addProperty("allow", response.headers().firstValue("Allow").orElse(""));
    result.addProperty("location", response.headers().firstValue("Location").orElse(""));
    result.addProperty("resourceInvoked", invoked);
    String type = response.headers().firstValue("Content-Type").orElse(""), body = response.body();
    if (body.isEmpty()) result.addProperty("bodyKind", "empty");
    else if (type.startsWith("application/json")) {
      result.addProperty("bodyKind", "json");
      if (response.statusCode() >= 400) result.add("error", JsonParser.parseString(body));
    } else if (type.startsWith("text/html")) {
      result.addProperty("bodyKind", "html");
      var matcher = TITLE.matcher(body);
      if (matcher.find()) result.addProperty("title", matcher.group(1));
    } else if (type.contains("xml")) result.addProperty("bodyKind", "xml");
    else {
      result.addProperty("bodyKind", "text");
      if (method.equals("OPTIONS")) result.addProperty("text", body);
    }
    return result;
  }
}
