package org.apache.ranger.plugin.policyengine;

import static org.junit.Assert.*;

import com.google.gson.*;
import java.nio.file.*;
import java.util.*;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher;
import org.apache.ranger.plugin.util.*;
import org.junit.Test;

public class ProviderSwitchOracle {
  private static final String PKG = "org.apache.ranger.plugin.contextenricher.";

  private static JsonObject fixture(String name) throws Exception {
    return JsonParser.parseString(Files.readString(Path.of("/fixtures/evaluator-state", name)))
        .getAsJsonObject();
  }

  private static JsonObject provider(String name, String option) {
    var def = new JsonObject();
    def.addProperty("name", name);
    def.addProperty("enricher", PKG + "Ranger" + name + "Enricher");
    var opts = new JsonObject();
    if (option != null) opts.addProperty("IsEnabled", option);
    opts.addProperty(
        name.equals("Tag") ? "tagRetrieverClassName" : "userStoreRetrieverClassName",
        PKG + "RangerAdmin" + name + "Retriever");
    def.add("enricherOptions", opts);
    return def;
  }

  @Test
  public void assignmentsAndDecisions() throws Exception {
    TestPolicyEngine.setUpBeforeClass();
    var gson = TestPolicyEngine.gsonBuilder;
    var tags = gson.fromJson(fixture("tags.json"), ServiceTags.class);
    var users =
        gson.fromJson(
            "{\"userStoreVersion\":1,\"userAttrMapping\":{\"tag_reader\":{\"label\":\"greenplum\"}}}",
            RangerUserStore.class);
    Path geoFile = Files.createTempFile("gp-provider-switch-", ".csv");
    Files.writeString(geoFile, "FROM,TO,CODE\n1.0.0.0,1.0.0.255,EU\n");
    int checks = 0;
    for (boolean disabled : new boolean[] {false, true}) {
      for (boolean tagService : new boolean[] {false, true}) {
        for (String value : Arrays.asList(null, "false", "FaLsE", " false ", "true", "0")) {
          var props = new Properties();
          props.setProperty(
              "ranger.plugin.greenplum.policyengine.option.disable.context.enrichers",
              Boolean.toString(disabled));
          props.setProperty(
              "ranger.plugin.greenplum.policyengine.option.disable.tag.retriever", "true");
          props.setProperty(
              "ranger.plugin.greenplum.policyengine.option.disable.userstore.retriever", "true");
          var context =
              new RangerPluginContext(
                  new RangerPluginConfig("greenplum", "gpdb_dev", "greenplum", props));
          var full = fixture("full.json");
          var service = tagService ? full.getAsJsonObject("tagPolicies") : full;
          var defs = new JsonArray();
          defs.add(provider("Tag", value));
          defs.add(provider("UserStore", value));
          var geo = new JsonObject();
          geo.addProperty("name", "Geo");
          geo.addProperty("enricher", PKG + "RangerFileBasedGeolocationProvider");
          var geoOpts = new JsonObject();
          geoOpts.addProperty("FilePath", geoFile.toString());
          if (value != null) geoOpts.addProperty("IsEnabled", value);
          geo.add("enricherOptions", geoOpts);
          defs.add(geo);
          service.getAsJsonObject("serviceDef").add("contextEnrichers", defs);
          var policies = gson.fromJson(full, ServicePolicies.class);
          var engine = new RangerPolicyEngineImpl(policies, context, new RangerRoles());
          try {
            var resource = new RangerAccessResourceImpl(Map.of("database", "classified"));
            resource.setServiceDef(policies.getServiceDef());
            var req =
                new RangerAccessRequestImpl(resource, "select", "tag_reader", Set.of(), Set.of());
            req.setAccessTime(new Date());
            req.setClientIPAddress("1.0.0.1");
            var active = engine.getPolicyEngine().getAllContextEnrichers();
            int found = 0;
            if (active != null)
              for (var enricher : active) {
                if (enricher instanceof RangerTagEnricher) {
                  ((RangerTagEnricher) enricher).setServiceTags(tags);
                } else if (enricher instanceof RangerUserStoreEnricher) {
                  ((RangerUserStoreEnricher) enricher).setRangerUserStore(users);
                }
                enricher.enrich(req);
                found++;
              }
            boolean enabled = !disabled && !"false".equalsIgnoreCase(value);
            String label = disabled + "/" + tagService + "/" + value;
            assertEquals(label, enabled ? 3 : 0, found);
            var assigned = RangerAccessRequestUtil.getRequestTagsFromContext(req.getContext());
            assertEquals(label, enabled ? 1 : 0, assigned == null ? 0 : assigned.size());
            assertEquals(
                label,
                enabled,
                RangerAccessRequestUtil.getRequestUserStoreFromContext(req.getContext()) != null);
            assertEquals(label, enabled ? "EU" : null, req.getContext().get("LOCATION_CODE"));
            assertEquals(
                label, enabled ? 2200L : -1L, engine.evaluatePolicies(req, 0, null).getPolicyId());
            checks++;
          } finally {
            engine.getPolicyEngine().preCleanup(true);
          }
        }
      }
    }
    System.out.println("CONTEXT_SWITCHES " + checks + " cases");
    Files.deleteIfExists(geoFile);
  }
}
