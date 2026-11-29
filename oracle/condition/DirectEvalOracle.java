package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.assertEquals;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Properties;
import java.util.TreeSet;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator;
import org.apache.ranger.plugin.util.ScriptEngineUtil;
import org.junit.Test;

public class DirectEvalOracle {
  @Test
  public void greenplumLiteralEvalPolicies() throws Exception {
    verify("direct-eval.json");
  }

  @Test
  public void greenplumFunctionLiterals() throws Exception {
    verify("function-literals.json");
  }

  @Test
  public void greenplumFunctionValueFrontier() throws Exception {
    verify("closed-function-values/outside-profile.json");
  }

  @Test
  public void greenplumUnresolvedFunctionSources() throws Exception {
    verify("static-function-sources/unresolved.json");
  }

  @Test
  public void greenplumRuntimeEval() throws Exception {
    verify("runtime-eval.json");
  }

  @Test
  public void greenplumEvalArguments() throws Exception {
    verify("eval-arguments.json");
  }

  @Test
  public void greenplumStaticConditionSyntax() throws Exception {
    verify("static-syntax.json");
  }

  @Test
  public void greenplumEvalDeclarations() throws Exception {
    verify("eval-declarations.json");
  }

  @Test
  public void globalScriptBindings() throws Exception {
    verify("jsr223-policies.json");
  }

  @Test
  public void greenplumLegacySyntax() throws Exception {
    verify("legacy-loops.json");
  }

  @Test
  public void greenplumExpressionClosureIf() throws Exception {
    verify("legacy-closure-if.json");
  }

  @Test
  public void greenplumMissingCtxMembers() throws Exception {
    var engine = ScriptEngineUtil.createScriptEngine(null);
    var request = new RangerAccessRequestImpl();
    request.setResource(new RangerAccessResourceImpl());
    var ctx = new RangerRequestScriptEvaluator(request, engine, false);
    engine.put("ctx", ctx);
    var members = new TreeSet<String>();
    for (var method : ctx.getClass().getMethods()) members.add(method.getName());
    for (var field : ctx.getClass().getFields()) members.add(field.getName());
    String enumerable = (String) engine.eval("var names=[]; for(var k in ctx)names.push(k); names.join(' ')");
    members.addAll(Arrays.asList(enumerable.split(" ")));
    var digest = MessageDigest.getInstance("SHA-256").digest(
        (String.join(" ", members) + "\n").getBytes(StandardCharsets.UTF_8));
    assertEquals("native Ranger ctx member inventory", "8513c0c93285607577b7c2782bc145595d7ad16e8db105543b1bb26dd9d30345",
        HexFormat.of().formatHex(digest));
    verify("ctx-missing.json");
  }

  @Test
  public void greenplumForEachControls() throws Exception {
    verify("foreach-controls.json");
  }

  @Test
  public void greenplumGroupHostValues() throws Exception {
    verify("group-host-controls.json");
    verify("group-host-values.json");
  }

  @Test
  public void greenplumStringRoleEnumeration() throws Exception {
    verify("string-role-enumeration.json");
  }

  @Test
  public void greenplumLocalStringCounts() throws Exception {
    verify("local-string-counts.json");
  }

  private void verify(String filename) throws Exception {
    var json = new ObjectMapper();
    var cases = json.readTree(Path.of("/fixtures/requestscripts", filename).toFile());
    var snapshot =
        (ObjectNode) json.readTree(Path.of("/fixtures/greenplum_programs.json").toFile());
    ObjectNode policy = (ObjectNode) snapshot.path("policies").get(0);
    ArrayNode policies = snapshot.putArray("policies");
    ArrayNode defs = (ArrayNode) snapshot.at("/serviceDef/policyConditions");
    for (boolean enabled : new boolean[] {false, true}) {
      ObjectNode def = ((ObjectNode) defs.get(0)).deepCopy();
      def.put("name", "eval_json_" + enabled);
      def.putObject("evaluatorOptions").put("enableJsonCtx", String.valueOf(enabled));
      defs.add(def);
    }
    for (int i = 0; i < cases.size(); i++) {
      JsonNode row = cases.get(i);
      ObjectNode p = policy.deepCopy().put("id", 2000 + i).put("name", row.path("name").asText());
      ((ArrayNode) p.at("/resources/database/values")).removeAll().add("literal_" + i);
      ((ArrayNode) p.at("/policyItems/0/conditions/0/values"))
          .removeAll()
          .add(row.path("script").asText());
      if (row.path("unconditionalItem").asBoolean()) {
        ObjectNode fallback = ((ObjectNode)p.at("/policyItems/0")).deepCopy();
        fallback.remove("conditions");
        ((ArrayNode)p.path("policyItems")).add(fallback);
      }
      if (row.has("json")) {
        ((ObjectNode) p.at("/policyItems/0/conditions/0"))
            .put("type", "eval_json_" + row.get("json").asBoolean());
      }
      policies.add(p);
    }
    snapshot.remove("tests");
    String service = snapshot.path("serviceName").asText();
    Path dir = Files.createTempDirectory(Path.of("/oracle/resources"), "literal-eval-");
    json.writeValue(dir.resolve(service + ".json").toFile(), snapshot);
    for (String suffix : new String[] {"_roles", "_tag", "_userstore"})
      Files.writeString(dir.resolve(service + suffix + ".json"), "{}");
    if (filename.equals("runtime-eval.json") || filename.equals("string-role-enumeration.json")) {
      Files.copy(
          Path.of("/fixtures/requestscripts/runtime-roles.json"),
          dir.resolve(service + "_roles.json"),
          java.nio.file.StandardCopyOption.REPLACE_EXISTING);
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
      var differences = new ArrayList<String>();
      for (int i = 0; i < cases.size(); i++) {
        var row = cases.get(i);
        var req = json.createObjectNode();
        var groups = req.putObject("user").put("name", row.path("requestUser").asText("alice")).putArray("groups");
        if (row.has("userGroups")) groups.addAll((ArrayNode)row.path("userGroups"));
        else groups.add("staff");
        var access = req.putObject("access").put("action", "alice");
        access.putObject("resource").put("name", "database:literal_" + i);
        access.putArray("permissions").add("select");
        var ctx = req.putObject("context").put("serviceName", service);
        if (row.has("code")) ctx.putObject("additionalInfo").put("code", row.get("code").asText());
        var wire = json.readValue(json.writeValueAsBytes(req), RangerAuthzRequest.class);
        JsonNode result = json.valueToTree(authorizer.authorize(wire));
        boolean allow = row.path("allow").asBoolean();
        String name = row.path("name").asText();
        JsonNode info = result.at("/permissions/select/access/policy");
        if (!(allow ? "ALLOW" : "DENY").equals(result.path("decision").asText())
            || info.path("id").asInt() != (allow ? i + 2000 : -1)
            || (allow ? info.path("version").asInt() != 2 : info.hasNonNull("version"))) {
          differences.add(name + " -> " + result);
        }
      }
      assertEquals(String.join("\n", differences), 0, differences.size());
    } finally {
      authorizer.close();
    }
  }
}
