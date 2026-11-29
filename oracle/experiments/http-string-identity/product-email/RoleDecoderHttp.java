import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

/** Exercises both stock role source clients. A fresh authorizer starts on the
 * same disk cache after the test switches the role endpoint to the given mode. */
public final class RoleDecoderHttp {
    private static final ObjectMapper JSON = new ObjectMapper();
    public static void main(String[] args) throws Exception {
        Path fixtures = Path.of(args[0]), rolesFile = Path.of(args[1]);
        var roles = JSON.readTree(rolesFile.toFile());
        var policies = (ObjectNode)JSON.readTree(fixtures.resolve("policies.json").toFile());
        var enricher = (ObjectNode)policies.at("/serviceDef/contextEnrichers/0/enricherOptions");
        enricher.remove("retriever_1_api");
        enricher.put("retriever_1_role", "attrName=_emailAddress");
        var input = (ArrayNode)JSON.readTree(fixtures.resolve("cases.json").toFile()).path("cases");
        for (var c : input) ((ObjectNode)c).putObject("expected");
        var result = JSON.createArrayNode();
        for (String profile : List.of("embedded", "embedded-restart", "embedded-missing", "admin", "admin-restart", "admin-304", "admin-500")) {
            boolean embedded = profile.startsWith("embedded");
            boolean restart = profile.contains("-");
            Path work = Files.createTempDirectory("role-decoder-http");
            Files.copy(rolesFile, work.resolve("roles.json"));
            Path policy = work.resolve("policies.json");
            JSON.writeValue(policy.toFile(), policies);
            var fixture = JSON.createObjectNode().put("mode","multi-role").put("convertEmailToUsername",true)
                    .put("restoreFromCache", restart).put("rolesFile","roles.json");
            fixture.set("cases",input);
            EmailSourceProfiles.unavailable = false;
            EmailSourceProfiles.propertiesFile = profile.equals("embedded-missing")
                    ? Path.of("/oracle/resources/pdp-corners/gpdb_dev_roles.json") : null;
            List<String> reads = new CopyOnWriteArrayList<>();
            var server = HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
            server.createContext("/", x -> {
                try(x) {
                    String path = x.getRequestURI().getPath();
                    byte[] output;
                    if (path.endsWith("/roles/download/gpdb_dev")) {
                        String query = x.getRequestURI().getQuery();
                        reads.add((EmailSourceProfiles.unavailable?"restart/":"seed/") + query);
                        int status = 200;
                        if (EmailSourceProfiles.unavailable && profile.equals("admin-304")) status = 304;
                        if (EmailSourceProfiles.unavailable && profile.equals("admin-500")) status = 500;
                        if (status == 200 && query.contains("lastKnownRoleVersion=4")) status = 304;
                        if (status != 200) { x.sendResponseHeaders(status,-1); return; }
                        output = JSON.writeValueAsBytes(roles);
                    } else if (path.endsWith("/policies/download/gpdb_dev")) {
                        output = JSON.writeValueAsBytes(policies);
                    } else { x.sendResponseHeaders(304,-1); return; }
                    x.getResponseHeaders().set("Content-Type","application/json");
                    x.sendResponseHeaders(200,output.length); x.getResponseBody().write(output);
                }
            });
            if (!embedded) fixture.putObject("properties")
                    .put("ranger.authz.default.policy.source.impl","org.apache.ranger.admin.client.RangerAdminRESTClient")
                    .put("ranger.authz.default.policy.rest.url","http://127.0.0.1:"+server.getAddress().getPort());
            JSON.writeValue(work.resolve("http.json").toFile(),fixture);
            server.start();
            try {
                EmailSourceHttpOracle.main(new String[]{work.resolve("http.json").toString(),policy.toString(),work.resolve("observed").toString()});
            } finally {server.stop(0);}
            var row = result.addObject().put("name",profile).putArray("responses");
            for (var response: JSON.readTree(work.resolve("observed").toFile())) {
                var out = row.addObject();
                for (String k: List.of("name","status","contentType","json")) out.set(k,response.required(k));
            }
            System.out.println("ROLE_DECODER_HTTP "+profile+" "+row.size()+" reads "+reads);
        }
        if (args.length == 4 && !result.equals(JSON.readTree(Path.of(args[3]).toFile()))) throw new AssertionError("HTTP results changed");
        JSON.writeValue(Path.of(args[2]).toFile(),result);
    }
}
