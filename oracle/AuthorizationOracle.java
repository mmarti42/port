package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.authz.model.RangerAuthzResult;
import org.apache.ranger.authz.model.RangerMultiAuthzRequest;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.apache.ranger.authz.embedded.PermissionsOracle.fixtures;
import static org.apache.ranger.authz.embedded.PermissionsOracle.mapper;
import static org.junit.Assert.assertEquals;

public final class AuthorizationOracle {
    @Test
    public void releaseEmbeddedTests() throws Exception {
        // Both unmodified Apache JUnit Jupiter test methods, including their
        // equality and audit assertions, backed by the original resource files.
        var release = new TestEmbeddedAuthorizer();
        release.testAuthzHive();
        release.testResourcePermissionsHive();
    }

    @Test
    public void authorizationResponses() throws Exception {
        observe("cases.json", "java-authz.json");
    }

    @Test
    public void evalPolicyProfile() throws Exception {
        observe("eval-profile.json", "java-eval-profile.json");
    }

    private void observe(String manifest, String output) throws Exception {
        ArrayNode rows = mapper.createArrayNode();
        for (JsonNode suite : mapper.readTree(fixtures.resolve("embedded").resolve(manifest).toFile())) {
            String path = suite.get("snapshot").asText();
            ObjectNode document = (ObjectNode) mapper.readTree(fixtures.resolve(path).toFile());
            String service = document.get("serviceName").asText();
            String type = document.path("serviceDef").path("name").asText();
            String inputDirectory = "/wire-" + manifest + "-" + rows.size();
            Path directory = Path.of("/oracle/resources" + inputDirectory);
            Files.createDirectories(directory);
            if (suite.has("additionalPolicies")) {
                ((ArrayNode)document.get("policies")).addAll((ArrayNode)suite.get("additionalPolicies"));
            }
            JsonNode tags = suite.has("tags") ? mapper.readTree(fixtures.resolve(suite.get("tags").asText()).toFile()) : document.get("serviceTags");
            if (tags!=null && document.has("tagPolicies")) {
                ObjectNode tagDef = (ObjectNode)document.path("tagPolicies").get("serviceDef");
                if (!tagDef.has("contextEnrichers")) {
                    tagDef.putArray("contextEnrichers").addObject().put("itemId",1).put("name","TagEnricher")
                        .put("enricher","org.apache.ranger.plugin.contextenricher.RangerTagEnricher")
                        .putObject("enricherOptions").put("tagRetrieverClassName","org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever");
                }
            }
            mapper.writeValue(directory.resolve(service + ".json").toFile(),document);
            ObjectNode empty = mapper.createObjectNode().put("serviceName",service);
            mapper.writeValue(directory.resolve(service + "_tag.json").toFile(),tags == null ? empty : tags);
            mapper.writeValue(directory.resolve(service + "_roles.json").toFile(),empty);
            mapper.writeValue(directory.resolve(service + "_userstore.json").toFile(),empty);
            Properties config = new Properties();
            config.setProperty("ranger.authz.init.services",service);
            config.setProperty("ranger.authz.service."+service+".servicetype",type);
            if (suite.path("defaultServiceForType").asBoolean()) {
                config.setProperty("ranger.authz.servicetype."+type+".default.service", service);
            }
            config.setProperty("ranger.authz.default.policy.source.impl","org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
            config.setProperty("ranger.authz.default.policy.source.embedded_resource.path",inputDirectory);
            config.setProperty("ranger.authz.default.is.fallback.supported",suite.path("fallbackSupported").asText("false"));
            config.setProperty("ranger.authz.audit.is.enabled","false");
            RangerEmbeddedAuthorizer authorizer = new RangerEmbeddedAuthorizer(config);
            try {
                authorizer.init();
                boolean apache = suite.has("apacheExpected");
                JsonNode tests = apache ? mapper.readTree(fixtures.resolve(suite.get("apacheExpected").asText()).toFile()) : suite.get("cases");
                for (JsonNode test : tests) {
                    if (apache && !test.has("request")) continue;
                    ObjectNode request = (ObjectNode)(apache ? test.get("request") : test.deepCopy());
                    if (!request.has("context")) request.putObject("context").put("serviceName",service).put("accessTime",1738368000000L);
                    ObjectNode row = rows.addObject().put("snapshot",path);
                    row.set("request",request);
                    JsonNode expectedError = suite.path("expectedErrors").get(request.path("requestId").asText());
                    try {
                        JsonNode result;
                        if (request.has("accesses")) {
                            result = mapper.valueToTree(authorizer.authorize(mapper.treeToValue(request,RangerMultiAuthzRequest.class)));
                        } else {
                            var actual = authorizer.authorize(mapper.treeToValue(request,RangerAuthzRequest.class));
                            if (apache) assertEquals(request.get("requestId").asText(),mapper.treeToValue(test.get("result"),RangerAuthzResult.class),actual);
                            result = mapper.valueToTree(actual);
                        }
                        if (expectedError != null) throw new AssertionError("expected authorization error: " + request);
                        row.set("result",result);
                    } catch (org.apache.ranger.authz.api.RangerAuthzException e) {
                        if (expectedError == null) throw e;
                        assertEquals(request.toString(), expectedError.asText(), e.getErrorCode().getCode());
                        row.put("error", e.getMessage());
                    }
                }
            } finally {
                authorizer.close();
            }
        }
        mapper.writerWithDefaultPrettyPrinter().writeValue(Path.of("/results").resolve(output).toFile(),rows);
    }
}
