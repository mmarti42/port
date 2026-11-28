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
import org.apache.ranger.authz.model.RangerResourcePermissionsRequest;
import org.junit.Test;

public class RoleBootstrapOracle {
  private final ObjectMapper mapper = new ObjectMapper();

  @Test
  public void startBeforeRoleSnapshot() throws Exception {
    for (boolean expand : new boolean[] {false, true}) {
      for (String mode : List.of("missing", "null", "object", "empty", "assigned", "nameless")) {
        checkBootstrap(mode, expand);
      }
    }
  }

  private void checkBootstrap(String mode, boolean expand) throws Exception {
    String service = "gp_bootstrap_" + mode + "_" + expand;
    var dir = Files.createTempDirectory(Path.of("/oracle/resources"), "roles-");
    ObjectNode policies =
        (ObjectNode) mapper.readTree(Path.of("/fixtures/acl/bootstrap-policies.json").toFile());
    policies.put("serviceName", service);
    mapper.writeValue(dir.resolve(service + ".json").toFile(), policies);
    for (String suffix : List.of("_tag", "_userstore"))
      Files.writeString(dir.resolve(service + suffix + ".json"), "{}");
    Path rolesFile = dir.resolve(service + "_roles.json");
    if (mode.equals("null")) Files.writeString(rolesFile, "null");
    if (mode.equals("object")) Files.writeString(rolesFile, "{}");
    boolean assigned = mode.equals("assigned") || mode.equals("nameless");
    if (mode.equals("empty") || assigned) {
      var roles = mapper.createObjectNode().put("roleVersion", 1);
      if (!mode.equals("nameless")) roles.put("serviceName", service);
      var list = roles.putArray("rangerRoles");
      if (assigned)
        list.addObject().put("name", "employee").putArray("users").addObject().put("name", "alice");
      mapper.writeValue(rolesFile.toFile(), roles);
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
    if (expand)
      config.setProperty(
          "ranger.plugin.greenplum.policyengine.option.disable.role.resolution", "false");
    var authorizer = new RangerEmbeddedAuthorizer(config);
    try {
      authorizer.init();
      ObjectNode acl = mapper.createObjectNode();
      acl.putObject("resource").put("name", "database:member");
      acl.putObject("context").put("serviceName", service);
      var permissions =
          mapper.valueToTree(
              authorizer.getResourcePermissions(
                  mapper.treeToValue(acl, RangerResourcePermissionsRequest.class)));
      assertEquals(mode, !expand, permissions.has("roles"));
      assertEquals(mode, expand && assigned, permissions.has("users"));
      assertFalse(mode, permissions.has("groups"));
      if (!expand || assigned) {
        String entry = expand ? "/users/alice/select/access" : "/roles/employee/select/access";
        assertEquals(mode, "ALLOW", permissions.at(entry + "/decision").asText());
        assertEquals(mode, 7601L, permissions.at(entry + "/policy/id").longValue());
        assertEquals(mode, 2L, permissions.at(entry + "/policy/version").longValue());
      }
      for (String user : List.of("alice", "bob")) {
        for (String db :
            List.of("member", "direct", "script", "outside", "any", "macro", "names")) {
          var req = mapper.createObjectNode();
          req.putObject("user").put("name", user);
          var access = req.putObject("access");
          access.putObject("resource").put("name", "database:" + db);
          access.putArray("permissions").add("select");
          req.putObject("context").put("serviceName", service);
          var wire = mapper.treeToValue(req, RangerAuthzRequest.class);
          JsonNode response = mapper.valueToTree(authorizer.authorize(wire));
          boolean member = assigned && user.equals("alice");
          long id =
              switch (db) {
                case "member" -> member ? 7601 : -1;
                case "direct" -> user.equals("alice") ? 7602 : -1;
                case "script" -> member ? 7603 : -1;
                case "outside" -> member ? -1 : 7604;
                case "any" -> member ? 7605 : -1;
                case "macro" -> member ? 7606 : -1;
                default -> 7607;
              };
          var label = mode + "/" + user + "/" + db;
          assertEquals(label, id >= 0 ? "ALLOW" : "DENY", response.path("decision").asText());
          var detail = response.at("/permissions/select/access");
          assertEquals(label, response.path("decision"), detail.path("decision"));
          assertEquals(label, id, detail.at("/policy/id").asLong(Long.MIN_VALUE));
          if (id == -1) assertFalse(label, detail.path("policy").has("version"));
          else assertEquals(label, id - 7599, detail.at("/policy/version").longValue());
        }
      }
    } finally {
      authorizer.close();
    }
  }
}
