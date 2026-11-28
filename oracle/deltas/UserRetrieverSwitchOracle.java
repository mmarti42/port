package org.apache.ranger.authz.embedded;

import static org.junit.Assert.*;

import com.google.gson.Gson;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;

public class UserRetrieverSwitchOracle {
  @Test
  public void automaticAndExplicitUserAttributes() throws Exception {
    var gson = new Gson();
    var file = Files.createTempFile("user-retriever-", ".properties");
    Files.writeString(file, "z=ops\n");
    for (boolean disabled : new boolean[] {false, true}) {
      var doc =
          JsonParser.parseString(
                  Files.readString(Path.of("/fixtures/userstore/dedup-policies.json")))
              .getAsJsonObject();
      var options =
          doc.getAsJsonObject("serviceDef")
              .getAsJsonArray("contextEnrichers")
              .get(0)
              .getAsJsonObject()
              .getAsJsonObject("enricherOptions");
      options.addProperty(
          "userStoreRetrieverClassName",
          "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever");
      options.addProperty("retriever_1_api", "attrName=team,dataFile=" + file);
      var props = new Properties();
      props.setProperty(
          "ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
      props.setProperty(
          "ranger.plugin.greenplum.policyengine.option.disable.userstore.retriever",
          Boolean.toString(disabled));
      props.setProperty(
          "ranger.plugin.greenplum.policy.cache.dir",
          Files.createTempDirectory("gp-user-cache-").toString());
      var embedded = new RangerAuthzPlugin("greenplum", "gpdb_dev", "greenplum", props);
      try {
        var plugin = embedded.getPlugin();
        var policies = gson.fromJson(doc, ServicePolicies.class);
        plugin.setPolicies(policies);
        var enricher = plugin.getUserStoreEnricher();
        assertNotNull(enricher);
        for (int stage = 0; stage < 3; stage++) {
          if (stage > 0) {
            String team = stage == 1 ? "dev" : "ops";
            var snapshot =
                gson.fromJson(
                    "{\"userStoreVersion\":"
                        + stage
                        + ",\"userAttrMapping\":{\"z\":{\"team\":\""
                        + team
                        + "\"}}}",
                    RangerUserStore.class);
            enricher.setRangerUserStore(snapshot);
          }
          var resource = new RangerAccessResourceImpl(Map.of("database", "attribute"));
          resource.setServiceDef(policies.getServiceDef());
          var req = new RangerAccessRequestImpl(resource, "select", "z", Set.of(), Set.of());
          req.setAccessTime(new Date());
          var result = plugin.isAccessAllowed(req);
          var users = RangerAccessRequestUtil.getRequestUserStoreFromContext(req.getContext());
          String team =
              users == null
                  ? null
                  : users.getUserAttrMapping().getOrDefault("z", Map.of()).get("team");
          String expected = stage == 0 ? (disabled ? null : "ops") : (stage == 1 ? "dev" : "ops");
          String label = disabled + "/" + stage;
          assertEquals(label, expected, team);
          assertEquals(label, "ops".equals(expected) ? 853L : -1L, result.getPolicyId());
        }
      } finally {
        embedded.cleanup();
      }
    }
    Files.deleteIfExists(file);
  }
}
