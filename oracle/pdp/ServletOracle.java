import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.authz.model.RangerAuthzResult;
import org.apache.ranger.pdp.RangerPdpStats;
import org.apache.ranger.pdp.RangerPdpStatusServlet;
import org.apache.ranger.pdp.config.RangerPdpConfig;
import org.apache.ranger.pdp.rest.RangerPdpApplication;
import org.apache.ranger.pdp.security.RangerPdpAuthNFilter;
import org.apache.ranger.pdp.security.RangerPdpRequestContextFilter;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;
import org.glassfish.jersey.servlet.ServletContainer;

import javax.servlet.Filter;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;

import static org.apache.ranger.pdp.config.RangerPdpConstants.*;

// Both the servlet filters and Jersey resource run unmodified. Only the final
// policy lookup is fixed so these checks exercise HTTP and runtime counters.
public class ServletOracle {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static class Authorizer extends RangerEmbeddedAuthorizer {
        volatile boolean loaded;
        Authorizer() { super(new Properties()); }
        @Override public Set<String> getLoadedServices() {
            return loaded ? Set.of("gpdb_dev") : Set.of();
        }
        @Override public RangerAuthzResult authorize(RangerAuthzRequest request) {
            return new RangerAuthzResult(request.getRequestId(), RangerAuthzResult.AccessDecision.ALLOW);
        }
    }

    private static void filter(Context ctx, Filter filter, String pattern, Map<String, String> params) {
        String name = filter.getClass().getSimpleName();
        FilterDef def = new FilterDef();
        def.setFilterName(name);
        def.setFilter(filter);
        params.forEach(def::addInitParameter);
        ctx.addFilterDef(def);
        FilterMap mapping = new FilterMap();
        mapping.setFilterName(name);
        mapping.addURLPattern(pattern);
        ctx.addFilterMap(mapping);
    }

    private static void equal(String name, Object expected, Object actual) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(name + ": expected [" + expected + "], got [" + actual + "]");
        }
    }

    private static void check(HttpClient client, URI base, JsonNode test) throws Exception {
        String name = test.get("name").asText();
        HttpRequest.Builder req = HttpRequest.newBuilder(base.resolve(test.get("path").asText()));
        test.path("headers").fields().forEachRemaining(e -> req.header(e.getKey(), e.getValue().asText()));
        String entity = test.has("entity") ? test.get("entity").toString() : test.path("raw").asText("");
        req.method(test.path("method").asText("GET"), HttpRequest.BodyPublishers.ofString(entity));
        HttpResponse<String> response = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
        equal(name, test.get("status").asInt(), response.statusCode());
        String id = response.headers().firstValue("X-Request-Id").orElse("");
        if (test.has("id")) {
            equal(name, test.get("id").asText(), id);
        } else {
            equal(name, 4, UUID.fromString(id).version());
            equal(name, 2, UUID.fromString(id).variant());
        }
        for (var field : Map.of("type", "Content-Type", "allow", "Allow", "challenge", "WWW-Authenticate").entrySet()) {
            if (test.has(field.getKey())) {
                equal(name, test.get(field.getKey()).asText(), response.headers().firstValue(field.getValue()).orElse(""));
            }
        }
        if (test.has("body")) equal(name, test.get("body").asText(), response.body());
        if (test.has("json")) {
            JsonNode actual = JSON.readTree(response.body());
            test.get("json").fields().forEachRemaining(e -> equal(name + " " + e.getKey(), e.getValue(), actual.get(e.getKey())));
        }
        if (test.has("metrics")) {
            var lines = response.body().lines().toList();
            test.get("metrics").fields().forEachRemaining(e -> {
                String prefix = "ranger_pdp_" + e.getKey();
                equal(name + " " + prefix, true, lines.contains(prefix + " " + e.getValue()));
            });
        }
    }

    public static void main(String[] args) throws Exception {
        JsonNode tests = JSON.readTree(Path.of(args[0]).toFile());
        Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(Files.createTempDirectory("pdp-servlets").toString());
        tomcat.setPort(0);
        tomcat.getConnector().setProperty("address", "127.0.0.1");
        Context ctx = tomcat.addContext("", Files.createTempDirectory("docbase").toString());
        RangerPdpStats stats = new RangerPdpStats();
        Authorizer authorizer = new Authorizer();
        ctx.getServletContext().setAttribute(SERVLET_CTX_ATTR_RUNTIME_STATE, stats);
        ctx.getServletContext().setAttribute(SERVLET_CTX_ATTR_AUTHORIZER, authorizer);
        filter(ctx, new RangerPdpRequestContextFilter(), "/*", Map.of());
        filter(ctx, new RangerPdpAuthNFilter(), "/authz/*", Map.of(
                PROP_AUTHN_TYPES, "jwt,header", PROP_AUTHN_HEADER_ENABLED, "true",
                PROP_AUTHN_HEADER_USERNAME, "X-Remote-User", PROP_AUTHN_JWT_ENABLED, "true",
                PROP_AUTHN_JWT_PROVIDER_URL, "http://127.0.0.1:1/jwks"));
        var app = new RangerPdpApplication(authorizer, new RangerPdpConfig());
        Tomcat.addServlet(ctx, "jersey", new ServletContainer(app)).setLoadOnStartup(1);
        ctx.addServletMappingDecoded("/authz/*", "jersey");
        for (var entry : Map.of("/health/live", RangerPdpStatusServlet.Mode.LIVE,
                "/health/ready", RangerPdpStatusServlet.Mode.READY, "/metrics", RangerPdpStatusServlet.Mode.METRICS).entrySet()) {
            Tomcat.addServlet(ctx, entry.getValue().name(), new RangerPdpStatusServlet(stats, entry.getValue()));
            ctx.addServletMappingDecoded(entry.getKey(), entry.getValue().name());
        }
        stats.setAuthorizerInitialized(true);
        stats.setServerStarted(true);
        stats.setAcceptingRequests(true);
        tomcat.start();
        try {
            URI base = URI.create("http://127.0.0.1:" + tomcat.getConnector().getLocalPort());
            HttpClient client = HttpClient.newHttpClient();
            for (JsonNode test : tests) {
                if (test.path("load").asBoolean()) authorizer.loaded = true;
                if (test.path("stop").asBoolean()) {
                    stats.setAcceptingRequests(false);
                    stats.setServerStarted(false);
                }
                check(client, base, test);
            }
            System.out.println("PDP servlet reference: " + tests.size() + " HTTP scenarios passed");
        } finally {
            tomcat.stop();
            tomcat.destroy();
        }
    }
}
