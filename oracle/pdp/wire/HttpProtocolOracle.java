package org.apache.ranger.pdp.wire;

import com.google.gson.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;
import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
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
import org.w3c.dom.*;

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
    verifyResourceOrderCanonicalization();
    System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
    Path fixturePath = Path.of(args[0]);
    JsonObject fixture = JSON.fromJson(Files.readString(fixturePath), JsonObject.class);
    for (JsonElement element : fixture.getAsJsonArray("cases")) {
      JsonObject expected = element.getAsJsonObject().getAsJsonObject("expected");
      if (expected != null && expected.has("wadl"))
        canonicalizeWADL(expected.getAsJsonObject("wadl"));
    }
    boolean generate = args.length > 2 && args[2].equals("--generate");
    System.setProperty("ranger.pdp.service.gp.delegation.users", "delegate");
    System.setProperty("ranger.pdp.service.*.delegation.users", "wilddelegate");
    System.setProperty("ranger.pdp.service.empty.delegation.users", " , ");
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
        String scheme = test.has("scheme") ? test.get("scheme").getAsString() : "http";
        // CoyoteAdapter uses connector scheme/secure to construct the servlet
        // request and Jersey base URI. Connections still stay on loopback HTTP.
        tomcat.getConnector().setScheme(scheme);
        tomcat.getConnector().setSecure(scheme.equals("https"));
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
        JsonObject actual =
            describe(
                response,
                stats.getTotalRequests() != before,
                method,
                scheme + "://127.0.0.1:" + port);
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
      System.clearProperty("ranger.pdp.service.*.delegation.users");
      System.clearProperty("ranger.pdp.service.empty.delegation.users");
    }
    Files.createDirectories(Path.of(args[1]).getParent());
    Files.writeString(Path.of(args[1]), JSON.toJson(observations));
    if (generate) Files.writeString(fixturePath, JSON.toJson(fixture) + "\n");
    if (!differences.isEmpty()) throw new AssertionError(String.join("\n", differences));
    System.out.println(
        "PDP_HTTP_PROTOCOL " + observations.size() + " real HTTP observations passed");
  }

  private static JsonObject describe(
      HttpResponse<String> response, boolean invoked, String method, String origin)
      throws Exception {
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
    } else if (type.contains("xml")) {
      result.addProperty("bodyKind", "xml");
      result.add("wadl", projectWADL(body, origin));
    } else {
      result.addProperty("bodyKind", "text");
      if (method.equals("OPTIONS")) result.addProperty("text", body);
    }
    return result;
  }

  private static JsonObject projectWADL(String body, String origin) throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setNamespaceAware(true);
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    Element root =
        factory
            .newDocumentBuilder()
            .parse(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)))
            .getDocumentElement();
    return canonicalizeWADL(describeXML(root, origin));
  }

  // Jersey map iteration can permute sibling resource declarations. Restrict
  // sorting to contiguous WADL-resource runs with distinct explicit paths.
  // All method/representation order and every attribute value remain compared.
  private static JsonObject canonicalizeWADL(JsonObject element) {
    JsonArray children = element.getAsJsonArray("children");
    if (children == null) return element;
    for (JsonElement child : children) canonicalizeWADL(child.getAsJsonObject());
    for (int start = 0; start < children.size(); ) {
      if (resourcePath(children.get(start)) == null) {
        start++;
        continue;
      }
      Set<String> seen = new HashSet<>();
      boolean unique = true;
      int end = start;
      while (end < children.size()) {
        String path = resourcePath(children.get(end));
        if (path == null) break;
        unique = seen.add(path) && unique;
        end++;
      }
      if (unique) {
        List<JsonElement> run = new ArrayList<>();
        for (int index = start; index < end; index++) run.add(children.get(index));
        run.sort(Comparator.comparing(HttpProtocolOracle::resourcePath));
        for (int index = start; index < end; index++) children.set(index, run.get(index - start));
      }
      start = end;
    }
    return element;
  }

  private static String resourcePath(JsonElement element) {
    JsonObject child = element.getAsJsonObject();
    if (!"{http://wadl.dev.java.net/2009/02}resource".equals(child.get("name").getAsString()))
      return null;
    JsonObject attrs = child.getAsJsonObject("attributes");
    return attrs != null && attrs.has("path") ? attrs.get("path").getAsString() : null;
  }

  private static void verifyResourceOrderCanonicalization() throws Exception {
    String post =
        "<method id=\"authorize\" name=\"POST\"><request><representation"
            + " mediaType=\"application/json\"/></request><response><representation"
            + " mediaType=\"application/json\"/></response></method>";
    String options = "<method id=\"apply\" name=\"OPTIONS\"/>";
    String first = "<resource path=\"/authorize\">" + post + options + "</resource>";
    String second =
        "<resource path=\"/permissions\"><method id=\"getResourcePermissions\""
            + " name=\"POST\"/></resource>";
    JsonObject want = projectResourceChildren(first + second);
    if (!want.equals(projectResourceChildren(second + first)))
      throw new AssertionError("sibling resource order is not canonical");
    for (String changed :
        List.of(
            first.replace(post + options, options + post) + second,
            first.replace("id=\"authorize\"", "id=\"different\"") + second,
            first.replace("application/json", "text/plain") + second,
            first
                    .replace("request", "temporary")
                    .replace("response", "request")
                    .replace("temporary", "response")
                + second,
            first.replace("path=\"/authorize\"", "path=\"/different\"") + second)) {
      if (want.equals(projectResourceChildren(changed)))
        throw new AssertionError("canonicalization hid a functional XML change");
    }
    String a = "<resource path=\"same\"><method id=\"one\" name=\"GET\"/></resource>";
    String b = "<resource path=\"same\"><method id=\"two\" name=\"GET\"/></resource>";
    if (projectResourceChildren(a + b).equals(projectResourceChildren(b + a)))
      throw new AssertionError("duplicate paths were reordered");
    String separator = "<method id=\"separator\" name=\"GET\"/>";
    if (projectResourceChildren(first + separator + second)
        .equals(projectResourceChildren(second + separator + first)))
      throw new AssertionError("resources moved across another XML element");
  }

  private static JsonObject projectResourceChildren(String children) throws Exception {
    return projectWADL(
        "<application xmlns=\"http://wadl.dev.java.net/2009/02\"><grammars/><resources"
            + " base=\"http://pdp:6500/authz/\"><resource path=\"/v1\">"
            + children
            + "</resource></resources></application>",
        "http://pdp:6500");
  }

  // Compare the complete functional tree, ignoring whitespace, namespace-prefix
  // spelling and Jersey's own generatedBy/hint documentation (not Go provenance).
  private static JsonObject describeXML(Element element, String origin) {
    JsonObject result = new JsonObject();
    result.addProperty("name", "{" + element.getNamespaceURI() + "}" + element.getLocalName());
    JsonObject attributes = new JsonObject();
    NamedNodeMap attrs = element.getAttributes();
    for (int index = 0; index < attrs.getLength(); index++) {
      Attr attr = (Attr) attrs.item(index);
      if (XMLConstants.XMLNS_ATTRIBUTE_NS_URI.equals(attr.getNamespaceURI())) continue;
      String name =
          attr.getNamespaceURI() == null
              ? attr.getName()
              : "{" + attr.getNamespaceURI() + "}" + attr.getLocalName();
      String value = attr.getValue();
      if (name.equals("base") && value.equals(origin + "/authz/")) value = "$ORIGIN/authz/";
      attributes.addProperty(name, value);
    }
    if (attributes.size() != 0) result.add("attributes", attributes);
    JsonArray children = new JsonArray();
    StringBuilder text = new StringBuilder();
    NodeList nodes = element.getChildNodes();
    for (int index = 0; index < nodes.getLength(); index++) {
      Node node = nodes.item(index);
      if (node instanceof Element) {
        Element child = (Element) node;
        if ("http://wadl.dev.java.net/2009/02".equals(child.getNamespaceURI())
            && "doc".equals(child.getLocalName())) continue;
        children.add(describeXML(child, origin));
      } else if (node.getNodeType() == Node.TEXT_NODE) text.append(node.getTextContent());
    }
    if (children.size() != 0) result.add("children", children);
    if (!text.toString().trim().isEmpty()) result.addProperty("text", text.toString().trim());
    return result;
  }
}
