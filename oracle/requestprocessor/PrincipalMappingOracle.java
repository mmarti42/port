package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Properties;
import org.apache.ranger.admin.client.EmbeddedResourcePolicySource;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.junit.Test;
import static org.junit.Assert.*;

public final class PrincipalMappingOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SERVICE = "gpdb_dev";
    private static final Map<String, String> OPTIONS = Map.of(
            "NameTransformation", "supports.name.transformation",
            "ConvertEmailToUsername", "convert.emailToUser",
            "UseRangerGroups", "use.rangerGroups",
            "UseOnlyRangerGroups", "use.only.rangerGroups");

    @Test public void greenplumPrincipalMapping() throws Exception {
        check("principal_mapping.json");
    }

    @Test public void nullableGroupScripts() throws Exception {
        check("null_group_scripts.json");
    }

    private static void check(String fileName) throws Exception {
        JsonNode fixture = JSON.readTree(Path.of("/fixtures/requestprocessor", fileName).toFile());
        int count = 0;
        for (JsonNode profile : fixture.path("profiles")) {
            Path dir = Files.createTempDirectory(Path.of("/oracle/resources"), "principal-mapping-");
            ObjectNode policies = fixture.<ObjectNode>deepCopy().withObject("/service");
            policies.set("serviceConfig", profile.get("serviceConfig"));
            JSON.writeValue(dir.resolve(SERVICE + ".json").toFile(), policies);
            JSON.writeValue(dir.resolve(SERVICE + "_userstore.json").toFile(), fixture.path("stores").get(profile.get("store").asText()));
            JSON.writeValue(dir.resolve(SERVICE + "_roles.json").toFile(), fixture.get("roles"));
            Files.writeString(dir.resolve(SERVICE + "_tag.json"), "{}");

            var props = new Properties();
            props.setProperty("ranger.authz.init.services", SERVICE);
            String prefix = "ranger.authz.service." + SERVICE + ".";
            props.setProperty(prefix + "servicetype", "greenplum");
            props.setProperty("ranger.authz.default.policy.source.impl", EmbeddedResourcePolicySource.class.getName());
            props.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/" + dir.getFileName());
            props.setProperty("ranger.authz.default.policy.cache.dir", Files.createTempDirectory("principal-cache-").toString());
            props.setProperty("ranger.authz.audit.is.enabled", "false");
            var options = profile.path("options");
            OPTIONS.forEach((key, suffix) -> {
                if (options.has(key)) props.setProperty(prefix + suffix, options.path(key).asText());
            });
            props.setProperty(prefix + "dedup.strings", Boolean.toString(!options.path("DisableUserStoreStringDedup").asBoolean()));

            var authorizer = new RangerEmbeddedAuthorizer(props);
            try {
                authorizer.init();
                for (JsonNode row : profile.path("tests")) {
                    var input = JSON.createObjectNode();
                    var user = input.putObject("user").put("name", row.path("user").asText());
                    if (row.has("groups")) user.set("groups", row.get("groups"));
                    var access = input.putObject("access");
                    access.putObject("resource").put("name", "database:" + row.path("database").asText());
                    access.putArray("permissions").add("select");
                    input.putObject("context").put("serviceName", SERVICE);
                    String label = profile.get("name").asText() + ": " + row;
                    var request = JSON.treeToValue(input, RangerAuthzRequest.class);
                    if (row.path("error").asBoolean()) {
                        assertThrows(label, NullPointerException.class, () -> authorizer.authorize(request));
                    } else {
                        JsonNode actual = JSON.valueToTree(authorizer.authorize(request));
                        long id = row.get("policyId").asLong();
                        String decision = id < 0 ? "DENY" : "ALLOW";
                        assertEquals(label, decision, actual.path("decision").asText());
                        assertEquals(label, decision, actual.at("/permissions/select/access/decision").asText());
                        assertEquals(label, id, actual.at("/permissions/select/access/policy/id").asLong());
                        assertEquals(label, id < 0 ? "" : profile.path("policyVersion").asText("9"), actual.at("/permissions/select/access/policy/version").asText());
                    }
                    count++;
                }
            } finally {
                authorizer.close();
            }
        }
        System.out.println("PRINCIPAL_MAPPING_PUBLIC " + count + " original RangerEmbeddedAuthorizer Greenplum decisions (" + fileName + ")");
    }
}
