package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import org.apache.ranger.admin.client.EmbeddedResourcePolicySource;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.authz.model.RangerMultiAuthzRequest;
import org.junit.Test;
import static org.junit.Assert.assertEquals;

public final class ContinuedPrincipalOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Path FIXTURES = Path.of("/fixtures/requestprocessor");
    private static final String SERVICE = "gpdb_dev";

    public static void main(String[] args) throws Exception {
        JSON.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[0]).toFile(), observe());
    }

    @Test public void identityAcrossPermissionsAndSubresources() throws Exception {
        JsonNode expected = JSON.readTree(FIXTURES.resolve("continued_principal_results.json").toFile());
        var actual = observe();
        assertEquals(expected, JSON.readTree(JSON.writeValueAsBytes(actual)));
        System.out.println("CONTINUED_PRINCIPAL_PUBLIC " + actual.size() + " complete Greenplum responses");
    }

    private static ArrayNode observe() throws Exception {
        JsonNode fixture = JSON.readTree(FIXTURES.resolve("continued_principals.json").toFile());
        Path dir = Files.createTempDirectory(Path.of("/oracle/resources"), "continued-principal-");
        JSON.writeValue(dir.resolve(SERVICE + ".json").toFile(), fixture.get("service"));
        JSON.writeValue(dir.resolve(SERVICE + "_roles.json").toFile(), fixture.get("roles"));
        Files.writeString(dir.resolve(SERVICE + "_userstore.json"), "{}");
        Files.writeString(dir.resolve(SERVICE + "_tag.json"), "{}");
        var props = new Properties();
        props.setProperty("ranger.authz.init.services", SERVICE);
        props.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
        props.setProperty("ranger.authz.service." + SERVICE + ".supports.name.transformation", "true");
        props.setProperty("ranger.authz.default.policy.source.impl", EmbeddedResourcePolicySource.class.getName());
        props.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/" + dir.getFileName());
        props.setProperty("ranger.authz.default.policy.cache.dir", Files.createTempDirectory("continued-cache-").toString());
        props.setProperty("ranger.authz.audit.is.enabled", "false");

        var authorizer = new RangerEmbeddedAuthorizer(props);
        var rows = JSON.createArrayNode();
        try {
            authorizer.init();
            for (var request : fixture.path("requests")) {
                JsonNode result = request.has("accesses")
                        ? JSON.valueToTree(authorizer.authorize(JSON.treeToValue(request, RangerMultiAuthzRequest.class)))
                        : JSON.valueToTree(authorizer.authorize(JSON.treeToValue(request, RangerAuthzRequest.class)));
                rows.add(result);
            }
        } finally {
            authorizer.close();
        }
        return rows;
    }
}
