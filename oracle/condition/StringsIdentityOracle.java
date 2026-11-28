package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.assertEquals;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.junit.Test;

/** Actual authorizer with JSON-decoded, shared and explicitly distinct Java values. */
public final class StringsIdentityOracle {
    @Test
    public void repeatedAndIndependentStringReferences() throws Exception {
        String base = "/fixtures/requestscripts/string-identities/";
        String output = "/results/java-string-identities.json";
        main(new String[] {base + "cases.json", base + "policies.json", output});
        ObjectMapper mapper = new ObjectMapper();
        assertEquals(
                mapper.readTree(Path.of(base + "java-native.json").toFile()),
                mapper.readTree(Path.of(output).toFile()));
    }

    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode cases = mapper.readTree(Path.of(args[0]).toFile());
        Path resources = Files.createTempDirectory(Path.of("/oracle/resources"), "string-identities-");
        Files.copy(Path.of(args[1]), resources.resolve("gpdb_dev.json"));
        for (String suffix : List.of("_roles", "_tag", "_userstore")) {
            Files.writeString(resources.resolve("gpdb_dev" + suffix + ".json"), "{}");
        }
        Properties options = new Properties();
        options.setProperty("ranger.authz.init.services", "gpdb_dev");
        options.setProperty("ranger.authz.service.gpdb_dev.servicetype", "greenplum");
        options.setProperty("ranger.authz.default.policy.source.impl",
                "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
        options.setProperty("ranger.authz.default.policy.source.embedded_resource.path",
                "/" + resources.getFileName());
        options.setProperty("ranger.authz.default.policy.cache.dir",
                Files.createTempDirectory("identities-cache-").toString());
        options.setProperty("ranger.authz.audit.is.enabled", "false");
        RangerEmbeddedAuthorizer authorizer = new RangerEmbeddedAuthorizer(options);
        ArrayNode observations = mapper.createArrayNode();
        try {
            authorizer.init();
            for (String mode : List.of("json", "shared", "distinct")) {
                for (JsonNode row : cases) {
                    RangerAuthzRequest request = mapper.readValue(
                            mapper.writeValueAsBytes(row.get("request")), RangerAuthzRequest.class);
                    if (mode.equals("shared")) {
                        String name = request.getUser().getName();
                        request.getAccess().setAction(name);
                        request.getContext().getAdditionalInfo().replaceAll((key, value) ->
                                name.equals(value) ? name : value);
                    } else if (mode.equals("distinct")) {
                        request.getUser().setName(new String(request.getUser().getName()));
                        request.getAccess().setAction(new String(request.getAccess().getAction()));
                        request.getContext().getAdditionalInfo().replaceAll((key, value) ->
                                value instanceof String ? new String((String)value) : value);
                    }
                    ObjectNode observed = observations.addObject();
                    observed.put("mode", mode).put("name", row.get("name").asText());
                    observed.put("javaUserActionIdentityBeforeCall",
                            request.getUser().getName() == request.getAccess().getAction());
                    observed.set("result", mapper.valueToTree(authorizer.authorize(request)));
                }
            }
        } finally {
            authorizer.close();
        }
        mapper.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[2]).toFile(), observations);
        System.out.println("STRINGS_IDENTITY_AUTHORIZE " + observations.size());
    }
}
