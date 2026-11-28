package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;

public class TagRetrieverSwitchOracle {
  @Test
  public void automaticAndExplicitAssignments() throws Exception {
    TestPolicyEngine.setUpBeforeClass();
    var gson = TestPolicyEngine.gsonBuilder;
    var path = Path.of("/fixtures/evaluator-state");
    var tags = gson.fromJson(Files.readString(path.resolve("tags.json")), ServiceTags.class);
    for (boolean disabled : new boolean[] {false, true}) {
      for (boolean onResource : new boolean[] {false, true}) {
        var full =
            JsonParser.parseString(Files.readString(path.resolve("full.json"))).getAsJsonObject();
        var service = onResource ? full : full.getAsJsonObject("tagPolicies");
        var definition = new JsonObject();
        definition.addProperty("name", "Tag");
        definition.addProperty(
            "enricher", "org.apache.ranger.plugin.contextenricher.RangerTagEnricher");
        var options = new JsonObject();
        options.addProperty(
            "tagRetrieverClassName",
            "org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever");
        options.addProperty("serviceTagsFileName", path.resolve("tags.json").toString());
        definition.add("enricherOptions", options);
        var defs = new JsonArray();
        defs.add(definition);
        service.getAsJsonObject("serviceDef").add("contextEnrichers", defs);
        var props = new Properties();
        props.setProperty(
            "ranger.plugin.greenplum.policyengine.option.disable.tag.retriever",
            Boolean.toString(disabled));
        var context =
            new RangerPluginContext(
                new RangerPluginConfig("greenplum", "gpdb_dev", "greenplum", props));
        var policies = gson.fromJson(full, ServicePolicies.class);
        var engine = new RangerPolicyEngineImpl(policies, context, new RangerRoles());
        try {
          var providers = engine.getPolicyEngine().getAllContextEnrichers();
          assertEquals(1, providers.size());
          var enricher = (RangerTagEnricher) providers.get(0);
          var empty = new ServiceTags();
          empty.setServiceName("gpdb_dev");
          empty.setTagVersion(0L);
          for (int stage = 0; stage < 3; stage++) {
            if (stage == 1) enricher.setServiceTags(empty);
            if (stage == 2) enricher.setServiceTags(tags);
            var resource = new RangerAccessResourceImpl(Map.of("database", "classified"));
            resource.setServiceDef(policies.getServiceDef());
            var request =
                new RangerAccessRequestImpl(resource, "select", "tag_reader", Set.of(), Set.of());
            request.setAccessTime(new Date());
            enricher.enrich(request);
            var result = engine.evaluatePolicies(request, 0, null);
            var expected = stage == 2 || (stage == 0 && !disabled);
            assertEquals(
                "disabled=" + disabled + " resource=" + onResource + " stage=" + stage,
                expected ? 2200L : -1L,
                result.getPolicyId());
          }
        } finally {
          engine.getPolicyEngine().preCleanup(true);
        }
      }
    }
  }
}
