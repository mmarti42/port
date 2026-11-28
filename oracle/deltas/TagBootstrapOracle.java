package org.apache.ranger.authz.embedded;

import static org.junit.Assert.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.junit.Test;

public class TagBootstrapOracle {
  private final ObjectMapper mapper = new ObjectMapper();
  private final Path fixtures = Path.of("/fixtures/evaluator-state");

  @Test
  public void policiesBeforeTagAssignments() throws Exception {
    var expected = mapper.readTree(fixtures.resolve("tag-bootstrap-results.json").toFile());
    for (boolean onResource : new boolean[] {false, true}) {
      for (String mode : List.of("missing", "null", "object", "empty", "assigned")) {
        check(mode, onResource, expected);
      }
    }
  }

  private void check(String mode, boolean onResource, JsonNode expected) throws Exception {
    String service = "gp_tag_bootstrap_" + mode + "_" + onResource;
    Path dir = Files.createTempDirectory(Path.of("/oracle/resources"), "initial-tags-");
    var policies = (ObjectNode) mapper.readTree(fixtures.resolve("full.json").toFile());
    policies.put("serviceName", service);
    var def = (ObjectNode) (onResource ? policies : policies.get("tagPolicies")).get("serviceDef");
    var enricher = def.putArray("contextEnrichers").addObject();
    enricher.put("name", "TagEnricher");
    enricher.put("enricher", "org.apache.ranger.plugin.contextenricher.RangerTagEnricher");
    enricher
        .putObject("enricherOptions")
        .put(
            "tagRetrieverClassName",
            "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever");
    mapper.writeValue(dir.resolve(service + ".json").toFile(), policies);
    for (String suffix : List.of("_roles", "_userstore"))
      Files.writeString(dir.resolve(service + suffix + ".json"), "{}");
    Path file = dir.resolve(service + "_tag.json");
    switch (mode) {
      case "null" -> Files.writeString(file, "null");
      case "object" -> Files.writeString(file, "{}");
      case "empty" -> mapper.writeValue(
          file.toFile(),
          mapper.createObjectNode().put("serviceName", service).put("tagVersion", 0));
      case "assigned" -> {
        var tags = (ObjectNode) mapper.readTree(fixtures.resolve("tags.json").toFile());
        tags.put("serviceName", service);
        ((ObjectNode) tags.at("/serviceResources/0")).put("serviceName", service);
        mapper.writeValue(file.toFile(), tags);
      }
    }
    var config = new Properties();
    config.setProperty("ranger.authz.init.services", service);
    config.setProperty("ranger.authz.service." + service + ".servicetype", "greenplum");
    config.setProperty(
        "ranger.authz.default.policy.source.impl",
        "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
    config.setProperty(
        "ranger.authz.default.policy.source.embedded_resource.path", "/" + dir.getFileName());
    config.setProperty("ranger.authz.audit.is.enabled", "false");
    var authorizer = new RangerEmbeddedAuthorizer(config);
    try {
      authorizer.init();
      for (String db : List.of("plain", "classified")) {
        String user = db.equals("plain") ? "reader" : "tag_reader";
        ObjectNode req = mapper.createObjectNode();
        req.putObject("user").put("name", user);
        var access = req.putObject("access");
        access.putObject("resource").put("name", "database:" + db);
        access.putArray("permissions").add("select");
        req.putObject("context").put("serviceName", service).put("accessTime", 1738368000000L);
        var result = authorizer.authorize(mapper.treeToValue(req, RangerAuthzRequest.class));
        String key =
            db.equals("plain") ? "plain" : mode.equals("assigned") ? "assigned" : "unassigned";
        assertEquals(
            mode + "/" + onResource + "/" + db,
            expected.get(key),
            mapper.readTree(mapper.writeValueAsBytes(result)));
      }
    } finally {
      authorizer.close();
    }
  }
}
