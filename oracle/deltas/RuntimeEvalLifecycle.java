package org.apache.ranger.authz.embedded;

import static org.apache.ranger.authz.embedded.PermissionsOracle.fixtures;
import static org.apache.ranger.authz.embedded.PermissionsOracle.gson;
import static org.apache.ranger.authz.embedded.PermissionsOracle.mapper;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Properties;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

public class RuntimeEvalLifecycle {
  private static final String SERVICE = "gpdb_dev";

  private static class Validator extends RangerEmbeddedAuthorizer {
    Validator(Properties props) {
      super(props);
    }

    void prepare(RangerAuthzRequest request) throws Exception {
      validateRequest(request);
    }
  }

  private static ServicePolicies snapshot(JsonNode stage) throws Exception {
    ObjectNode full =
        (ObjectNode) mapper.readTree(fixtures.resolve("greenplum_programs.json").toFile());
    int version = stage.get("version").asInt();
    full.put("policyVersion", version);
    ObjectNode policy = (ObjectNode) full.at("/policies/0");
    full.putArray("policies").add(policy);
    policy.put("name", "runtime").put("id", 3100 + version).put("version", version);
    ((ArrayNode) policy.at("/resources/database/values")).removeAll().add("dynamic");
    ((ArrayNode) policy.at("/policyItems/0/conditions/0/values"))
        .removeAll()
        .add(stage.get("script").asText());
    return gson.fromJson(full.toString(), ServicePolicies.class);
  }

  private static int check(RangerAuthzPlugin embedded, Validator validator, JsonNode stage)
      throws Exception {
    int version = stage.get("version").asInt();
    for (JsonNode row : stage.get("rows")) {
      ObjectNode request = mapper.createObjectNode();
      ObjectNode user = request.putObject("user").put("name", "alice");
      if (row.path(2).isObject()) {
        user.put("name", row.get(2).get("user").asText());
        user.set("groups", row.get(2).get("groups"));
      }
      ObjectNode access = request.putObject("access");
      access.putArray("permissions").add("select");
      access.putObject("resource").put("name", "database:dynamic");
      request
          .putObject("context")
          .put("serviceName", SERVICE)
          .putObject("additionalInfo")
          .put("code", row.get(0).asText());
      var wire = mapper.readValue(mapper.writeValueAsBytes(request), RangerAuthzRequest.class);
      validator.prepare(wire);
      JsonNode result = mapper.valueToTree(embedded.authorize(wire, null));
      boolean allow = row.get(1).asBoolean();
      assertEquals(version + "/" + row, allow ? "ALLOW" : "DENY", result.get("decision").asText());
      JsonNode policy = result.at("/permissions/select/access/policy");
      assertEquals(allow ? 3100 + version : -1, policy.path("id").asInt());
      if (allow) {
        assertEquals(version, policy.path("version").asInt());
      } else {
        assertFalse(policy.hasNonNull("version"));
      }
    }
    return stage.get("rows").size();
  }

  @Test
  public void perRequestAndGeneration() throws Exception {
    verify("runtime-lifecycle.json", 25);
  }

  @Test
  public void declaredLocalsAcrossTenants() throws Exception {
    verify("declaration-isolation.json", 14);
  }

  private void verify(String suite, int expected) throws Exception {
    JsonNode stages = mapper.readTree(fixtures.resolve("requestscripts").resolve(suite).toFile());
    Properties props = new Properties();
    props.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
    props.setProperty(
        "ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
    var current = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", props);
    var previous = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", props);
    try {
      var validator = new Validator(props);
      previous.getPlugin().setPolicies(snapshot(stages.get(0)));
      int count = 0;
      for (JsonNode stage : stages) {
        current.getPlugin().setPolicies(snapshot(stage));
        count += check(current, validator, stage);
      }
      count += check(previous, validator, stages.get(0));
      assertEquals(expected, count);
    } finally {
      current.cleanup();
      previous.cleanup();
    }
  }
}
