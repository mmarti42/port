package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import com.google.gson.Gson;
import java.lang.reflect.Field;
import java.nio.file.*;
import java.util.*;
import org.apache.ranger.authz.model.*;
import org.apache.ranger.plugin.policyengine.*;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

/** Original embedded plugin configuration and real decisions, no mock evaluator. */
public class CustomConditionsOptionOracle {
  static final ObjectMapper JSON =
      new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
  static final Gson GSON = new Gson();

  @Test
  public void embeddedOptionMatrix() throws Exception {
    main(
        new String[] {
          "/fixtures/plugin_options/custom_conditions", "/results/java-custom-conditions.json"
        });
  }

  public static void main(String[] args) throws Exception {
    Path input = Path.of(args[0]);
    JsonNode fixture = JSON.readTree(input.resolve("cases.json").toFile());
    Path resources = Path.of("/oracle/resources/condition-option");
    Files.createDirectories(resources);
    Files.copy(
        input.resolve("snapshot.json"),
        resources.resolve("gpdb_dev.json"),
        StandardCopyOption.REPLACE_EXISTING);
    for (String suffix : List.of("_tag", "_roles", "_userstore"))
      Files.writeString(
          resources.resolve("gpdb_dev" + suffix + ".json"), "{\"serviceName\":\"gpdb_dev\"}");
    ArrayNode rows = JSON.createArrayNode();
    for (JsonNode mode : fixture.get("modes")) {
      Properties props = new Properties();
      props.setProperty("ranger.authz.init.services", "gpdb_dev");
      props.setProperty("ranger.authz.service.gpdb_dev.servicetype", "greenplum");
      props.setProperty(
          "ranger.authz.default.policy.source.impl",
          "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
      props.setProperty(
          "ranger.authz.default.policy.source.embedded_resource.path", "/condition-option");
      props.setProperty("ranger.authz.audit.is.enabled", "false");
      props.setProperty(
          "ranger.authz.default.policy.cache.dir",
          Files.createTempDirectory("condition-option-cache").toString());
      mode.get("properties")
          .fields()
          .forEachRemaining(e -> props.setProperty(e.getKey(), e.getValue().asText()));
      RangerEmbeddedAuthorizer authz = new RangerEmbeddedAuthorizer(props);
      try {
        authz.init();
        Field field = RangerEmbeddedAuthorizer.class.getDeclaredField("plugins");
        field.setAccessible(true);
        RangerBasePlugin plugin =
            ((Map<String, RangerAuthzPlugin>) field.get(authz)).get("gpdb_dev").getPlugin();
        boolean disabled = plugin.getConfig().getPolicyEngineOptions().disableCustomConditions;
        if (disabled != mode.get("disabled").asBoolean())
          throw new AssertionError(mode + " actual option=" + disabled);
        for (String phase :
            disabled ? List.of("initial", "delta", "unknown-class") : List.of("initial", "delta")) {
          if (phase.equals("delta")) {
            ServicePolicies delta =
                GSON.fromJson(Files.readString(input.resolve("delta.json")), ServicePolicies.class);
            plugin.setPolicies(delta);
            if (plugin.getPolicyVersion() != 2)
              throw new AssertionError("real delta was not applied");
          }
          if (phase.equals("unknown-class"))
            plugin.setPolicies(
                GSON.fromJson(
                    Files.readString(input.resolve("unknown.json")), ServicePolicies.class));
          for (JsonNode q : fixture.get("queries")) {
            ObjectNode req = JSON.createObjectNode();
            req.putObject("user").put("name", "alice");
            ObjectNode access = req.putObject("access");
            access.putObject("resource").put("name", q.get("rrn").asText());
            access.putArray("permissions").add("select");
            access.put("action", "select");
            req.putObject("context")
                .put("serviceName", "gpdb_dev")
                .put("accessTime", 1738368000000L);
            ObjectNode row =
                rows.addObject()
                    .put("mode", mode.get("name").asText())
                    .put("disabled", disabled)
                    .put("phase", phase)
                    .put("name", q.get("name").asText());
            row.set(
                "authorization",
                JSON.valueToTree(authz.authorize(JSON.treeToValue(req, RangerAuthzRequest.class))));
            var perm =
                new RangerResourcePermissionsRequest(
                    JSON.treeToValue(access.get("resource"), RangerResourceInfo.class),
                    JSON.treeToValue(req.get("context"), RangerAccessContext.class));
            row.set("permissions", JSON.valueToTree(authz.getResourcePermissions(perm)));
            Map<String, Object> elements =
                JSON.convertValue(q.at("/request/resource/elements"), Map.class);
            RangerAccessRequestImpl raw =
                new RangerAccessRequestImpl(
                    new RangerAccessResourceImpl(elements), "select", "alice", Set.of(), Set.of());
            raw.setAccessTime(new Date(1738368000000L));
            raw.setAction("select");
            RangerResourceACLs acls = plugin.getResourceACLs(raw);
            ObjectNode acl = row.putObject("acls");
            acl.set("users", principal(acls.getUserACLs()));
            acl.set("groups", principal(acls.getGroupACLs()));
            acl.set("roles", principal(acls.getRoleACLs()));
            ArrayNode masks = acl.putArray("masks");
            acls.getDataMasks().forEach(m -> masks.add(m.getIsConditional()));
            ArrayNode filters = acl.putArray("filters");
            acls.getRowFilters().forEach(m -> filters.add(m.getIsConditional()));
          }
          if (phase.equals("initial"))
            verifyRawCache(Path.of(props.getProperty("ranger.authz.default.policy.cache.dir")));
        }
      } finally {
        authz.close();
      }
    }
    JsonNode expected = JSON.readTree(input.resolve("expected.json").toFile());
    if (rows.size() != 234 || !expected.equals(JSON.readTree(JSON.writeValueAsBytes(rows)))) {
      throw new AssertionError(
          "Custom condition option matrix differs from the234 captured real decisions");
    }
    JSON.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[1]).toFile(), rows);
    System.out.println("CONDITION_OPTION_JAVA " + rows.size() + " real embedded observations");
  }

  static void verifyRawCache(Path directory) throws Exception {
    boolean found = false;
    try (var paths = Files.walk(directory)) {
      for (Path path : paths.filter(Files::isRegularFile).toList()) {
        if (!path.toString().endsWith(".json")) continue;
        JsonNode value = JSON.readTree(path.toFile());
        if (value.has("policies")) {
          found = true;
          if (!value.toString().contains("\"conditions\"")
              || !value.toString().contains("\"false\""))
            throw new AssertionError("real Java cache lost raw conditions");
        }
      }
    }
    if (!found) throw new AssertionError("no genuine Java policy cache was written");
  }

  static ObjectNode principal(Map<String, Map<String, RangerResourceACLs.AccessResult>> values) {
    ObjectNode result = JSON.createObjectNode();
    values.forEach(
        (name, rights) -> {
          ObjectNode p = result.putObject(name);
          rights.forEach(
              (permission, value) ->
                  p.putObject(permission)
                      .put("result", value.getResult())
                      .put("isFinal", value.getIsFinal())
                      .put("policyId", value.getPolicy().getId())
                      .set("policyVersion", JSON.valueToTree(value.getPolicy().getVersion())));
        });
    return result;
  }
}
