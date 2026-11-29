package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.util.ScriptEngineUtil;
import org.mozilla.javascript.NativeArray;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.Assert.assertEquals;

public class CollectionPoliciesOracle {
    @Test public void greenplumCollectionPolicies() throws Exception {
        var json = new ObjectMapper();
        var cases = (ArrayNode) json.readTree(Path.of("/fixtures/requestscripts/collections.json").toFile());
        cases.addAll((ArrayNode) json.readTree(Path.of("/fixtures/requestscripts/group-key-origins.json").toFile()));
        cases.addAll((ArrayNode) json.readTree(Path.of("/fixtures/requestscripts/group-key-boundaries.json").toFile()));
        appendLocalPolicies(cases, json);
        cases.addAll((ArrayNode) json.readTree(Path.of("/fixtures/requestscripts/group-key-raw.json").toFile()));
        var snapshot = (ObjectNode) json.readTree(Path.of("/fixtures/greenplum_programs.json").toFile());
        ObjectNode policy = (ObjectNode) snapshot.path("policies").get(0);
        ArrayNode policies = snapshot.putArray("policies");
        for (int i = 0; i < cases.size(); i++) {
            JsonNode row = cases.get(i);
            ObjectNode p = policy.deepCopy().put("id", 2000+i).put("name", row.path("name").asText());
            ((ArrayNode)p.at("/resources/database/values")).removeAll().add("collection_"+i);
            ((ArrayNode)p.at("/policyItems/0/conditions/0/values")).removeAll().add(row.path("script").asText());
            policies.add(p);
        }
        snapshot.remove("tests");
        String service = snapshot.path("serviceName").asText();
        Path dir = Files.createTempDirectory(Path.of("/oracle/resources"), "collections-");
        json.writeValue(dir.resolve(service+".json").toFile(), snapshot);
        for (String suffix : new String[]{"_roles","_tag","_userstore"}) Files.writeString(dir.resolve(service+suffix+".json"), "{}");
        var config = new Properties();
        config.setProperty("ranger.authz.init.services",service);
        config.setProperty("ranger.authz.service."+service+".servicetype","greenplum");
        config.setProperty("ranger.authz.default.policy.source.impl","org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
        config.setProperty("ranger.authz.default.policy.source.embedded_resource.path","/"+dir.getFileName());
        config.setProperty("ranger.authz.audit.is.enabled","false");
        var authorizer = new RangerEmbeddedAuthorizer(config);
        try {
            authorizer.init();
            for (int i = 0; i < cases.size(); i++) {
                var row = cases.get(i);
                var req = json.createObjectNode();
                req.putObject("user").put("name","alice");
                var access = req.putObject("access");
                access.putObject("resource").put("name","database:collection_"+i);
                access.putArray("permissions").add("select");
                req.putObject("context").put("serviceName",service);
                JsonNode result = json.valueToTree(authorizer.authorize(json.treeToValue(req,RangerAuthzRequest.class)));
                boolean allow = row.path("allow").asBoolean();
                String name = row.path("name").asText();
                assertEquals(name,allow?"ALLOW":"DENY",result.path("decision").asText());
                assertEquals(name,allow?"ALLOW":"DENY",result.at("/permissions/select/access/decision").asText());
                assertEquals(name,allow?i+2000:-1,result.at("/permissions/select/access/policy/id").asInt());
                if (allow) assertEquals(name,2,result.at("/permissions/select/access/policy/version").asInt());
            }
        } finally {
            authorizer.close();
        }
    }

    private static void appendLocalPolicies(ArrayNode cases, ObjectMapper json) throws Exception {
        var reference = json.readTree(Path.of("/fixtures/requestscripts/group-key-locals.json").toFile());
        var engine = ScriptEngineUtil.createScriptEngine(null);
        for (var row : reference) {
            String name = row.path("name").asText(), callback = row.path("callback").asText();
            String expected = row.path("groups").toString();
            var observed = (NativeArray) engine.eval("var cb=" + callback + ";var saved=[];"
                    + "var g=Map.groupBy([0,1,2],function(i){var k=cb(i);saved.push(k);return k});"
                    + "[saved,JSON.stringify(Array.from(g.values()))]");
            var keys = (NativeArray) observed.get(0, observed);
            assertEquals(name, 3L, keys.getLength());
            for (int i = 0; i < 3; i++) {
                assertEquals(name, row.path("classes").get(i).asText(), keys.get(i, keys).getClass().getSimpleName());
            }
            assertEquals(name, expected, observed.get(1, observed));
            String grouped = "var g=Map.groupBy([0,1,2]," + callback + "); JSON.stringify(Array.from(g.values())).slice(1,-1)";
            String elements = expected.substring(1, expected.length() - 1);
            for (boolean matches : new boolean[]{true, false}) {
                cases.addObject().put("name", name + " / " + (matches ? "matches" : "differs"))
                        .put("script", grouped + (matches ? "===" : "!==") + "'" + elements + "'").put("allow", matches);
            }
        }
    }
}
