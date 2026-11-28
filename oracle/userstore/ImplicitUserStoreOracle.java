package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import com.google.gson.Gson;
import java.lang.reflect.Field;
import java.nio.file.*;
import java.util.*;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

/** Decisions from the original embedded Greenplum plugin under each actual plugin configuration. */
public final class ImplicitUserStoreOracle {
    static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    static final Gson GSON = new Gson();
    static final String NAME = "gpdb_dev";

    @Test public void implicitUserStoreProfiles() throws Exception {
        run(Path.of("/fixtures/plugin_options/implicit_users"), Path.of("/results/java-implicit-users.json"), true);
    }

    public static void main(String[] args) throws Exception { run(Path.of(args[0]), Path.of(args[1]), args.length < 3); }

    static void run(Path fixtures, Path output, boolean verify) throws Exception {
        Path resources = Path.of("/oracle/resources/implicit-attributes");
        Files.createDirectories(resources);
        ArrayNode actual = JSON.createArrayNode();
        for (JsonNode profile : JSON.readTree(fixtures.resolve("profiles.json").toFile())) {
            Path cache = Files.createTempDirectory("implicit-u");
            Files.copy(fixtures.resolve(profile.get("start").asText()), resources.resolve(NAME+".json"), StandardCopyOption.REPLACE_EXISTING);
            for (String suffix : List.of("_tag", "_roles")) Files.writeString(resources.resolve(NAME+suffix+".json"), "{\"serviceName\":\"gpdb_dev\"}");
            Path users = resources.resolve(NAME+"_userstore.json");
            if (profile.get("userStore").isNull()) Files.deleteIfExists(users);
            else Files.copy(fixtures.resolve(profile.get("userStore").asText()), users, StandardCopyOption.REPLACE_EXISTING);
            Properties props = new Properties();
            props.setProperty("ranger.authz.init.services", NAME);
            props.setProperty("ranger.authz.service.gpdb_dev.servicetype", "greenplum");
            props.setProperty("ranger.authz.default.policy.source.impl", "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
            props.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/implicit-attributes");
            props.setProperty("ranger.authz.default.policy.cache.dir", cache.toString());
            props.setProperty("ranger.authz.audit.is.enabled", "false");
            profile.get("properties").fields().forEachRemaining(pair -> props.setProperty("ranger.authz.default."+pair.getKey(), pair.getValue().asText()));
            profile.path("overrides").fields().forEachRemaining(pair -> props.setProperty(pair.getKey(),pair.getValue().asText()));
            RangerEmbeddedAuthorizer authz = new RangerEmbeddedAuthorizer(props);
            try {
                authz.init();
                RangerBasePlugin plugin = plugin(authz);
                List<String> phases = new ArrayList<>(List.of("initial"));
                profile.get("steps").forEach(step -> phases.add(step.asText()));
                for (String phase : phases) {
                    if (phase.equals("roles")) plugin.setRoles(GSON.fromJson("{\"serviceName\":\"gpdb_dev\",\"roleVersion\":2,\"rangerRoles\":[]}",RangerRoles.class));
                    else if (phase.equals("cache")) {
                        authz.close();
                        Files.delete(resources.resolve(NAME+".json"));
                        authz = new RangerEmbeddedAuthorizer(props);
                        authz.init();
                        plugin = plugin(authz);
                    } else if (!phase.equals("initial")) {
                        ServicePolicies update = GSON.fromJson(Files.readString(fixtures.resolve(phase)), ServicePolicies.class);
                        plugin.setPolicies(update);
                    }
                    ObjectNode row = actual.addObject().put("profile",profile.get("name").asText()).put("phase",phase).put("policyVersion",plugin.getPolicyVersion());
                    try (var paths = Files.walk(cache)) {
                        for (Path path : paths.filter(Files::isRegularFile).toList()) {
                            JsonNode cached = JSON.readTree(path.toFile());
                            if (cached.has("serviceDef")) row.put("cachedDeclaration",java.util.stream.StreamSupport.stream(cached.path("serviceDef").path("contextEnrichers").spliterator(), false).anyMatch(e -> e.path("enricher").asText().equals("org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher")));
                        }
                    }
                    for (String res : List.of("always","attr","none","store")) {
                        ObjectNode request = JSON.createObjectNode(); request.putObject("user").put("name","reader");
                        request.putObject("context").put("serviceName",NAME);
                        ObjectNode access = request.putObject("access");
                        access.putObject("resource").put("name","database:"+res);
                        access.putArray("permissions").add("select");
                        row.put(res,JSON.valueToTree(authz.authorize(JSON.treeToValue(request,RangerAuthzRequest.class))).path("decision").asText());
                    }
                }
            } finally { authz.close(); }
        }
        JSON.writerWithDefaultPrettyPrinter().writeValue(output.toFile(),actual);
        if (verify && !JSON.readTree(JSON.writeValueAsBytes(actual)).equals(JSON.readTree(fixtures.resolve("results.json").toFile()))) throw new AssertionError("Implicit user-store profiles differ");
        var detectors = JSON.createObjectNode();
        for (JsonNode row : JSON.readTree(fixtures.resolve("detection.json").toFile())) {
            var candidate = GSON.fromJson(row.get("document").toString(),ServicePolicies.class);
            detectors.put(row.get("name").asText(), org.apache.ranger.plugin.util.ServiceDefUtil.addUserStoreEnricherIfNeeded(candidate, "test", "60000"));
        }
        if (verify && !detectors.equals(JSON.readTree(fixtures.resolve("detected.json").toFile()))) throw new AssertionError("Reference detector changed");
        if (!verify) JSON.writerWithDefaultPrettyPrinter().writeValue(output.resolveSibling("detected.json").toFile(),detectors);
        System.out.println("IMPLICIT_USERSTORE_DETECTION " + detectors.size()+" original ranger projections");
        System.out.println("IMPLICIT_USERSTORE_JAVA "+actual.size()+" profile/phase rows, "+(4*actual.size())+" embedded decisions");
    }
    @SuppressWarnings("unchecked")
    static RangerBasePlugin plugin(RangerEmbeddedAuthorizer authz) throws Exception {
        Field plugins = RangerEmbeddedAuthorizer.class.getDeclaredField("plugins");
        plugins.setAccessible(true);
        return ((Map<String,RangerAuthzPlugin>)plugins.get(authz)).get(NAME).getPlugin();
    }
}
