package org.apache.ranger.authz.embedded;

import static org.apache.ranger.authz.embedded.PermissionsOracle.*;
import static org.junit.Assert.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Properties;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

public class StaticConditionLifecycle extends RangerEmbeddedAuthorizer {
  private static final String SERVICE = "gpdb_dev";

  private static Properties config() {
    var config = new Properties();
    config.setProperty("ranger.authz.service." + SERVICE + ".servicetype", "greenplum");
    config.setProperty(
        "ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
    return config;
  }

  public StaticConditionLifecycle() {
    super(config());
  }

  @Test
  public void syntaxAcrossPolicyDeltas() throws Exception {
    var suite = mapper.readTree(fixtures.resolve("requestscripts/syntax-lifecycle.json").toFile());
    var embedded = new RangerAuthzPlugin("greenplum", SERVICE, "greenplum", config());
    try {
      for (JsonNode stage : suite.get("stages")) {
        ObjectNode raw = stage.deepCopy();
        raw.remove("checks");
        raw.set("serviceDef", suite.get("serviceDef"));
        raw.put("serviceName", SERVICE).put("serviceId", 100);
        var doc = gson.fromJson(raw.toString(), ServicePolicies.class);
        if (raw.has("policyDeltas")) doc.setPolicies(null);
        embedded.getPlugin().setPolicies(doc);
        for (JsonNode row : stage.get("checks")) {
          var wire = mapper.createObjectNode();
          wire.putObject("user").put("name", "alice");
          var access = wire.putObject("access");
          access.putObject("resource").put("name", "database:" + row.get(0).asText());
          access.putArray("permissions").add("select");
          wire.putObject("context").put("serviceName", SERVICE);
          var request = mapper.treeToValue(wire, RangerAuthzRequest.class);
          validateRequest(request);
          JsonNode response = mapper.valueToTree(embedded.authorize(request, null));
          int id = row.get(1).asInt();
          assertEquals(
              row.toString(), id < 0 ? "DENY" : "ALLOW", response.path("decision").asText());
          var policy = response.at("/permissions/select/access/policy");
          assertEquals(row.toString(), id, policy.path("id").asInt());
          if (id < 0) assertFalse(row.toString(), policy.hasNonNull("version"));
          else assertEquals(row.toString(), row.get(2).asInt(), policy.path("version").asInt());
          if (row.size() > 3) {
            var permission = response.at("/permissions/select");
            assertEquals(
                row.toString(),
                row.get(3).asText(),
                permission.at("/dataMask/maskedValue").asText());
            assertEquals(
                row.toString(),
                row.get(4).asText(),
                permission.at("/rowFilter/filterExpr").asText());
          }
        }
      }
    } finally {
      embedded.cleanup();
    }
  }
}
