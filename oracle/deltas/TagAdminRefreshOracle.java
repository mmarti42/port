package org.apache.ranger.authz.embedded;

import static org.junit.Assert.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.junit.Test;

/** Runs the released Admin REST client, tag retriever, refresher and Greenplum evaluator. */
public class TagAdminRefreshOracle {
  private static final String SERVICE = "gpdb_dev";
  private final ObjectMapper mapper = new ObjectMapper();
  private ObjectNode policies;
  private volatile JsonNode tags;
  private volatile String tagBody;
  private volatile boolean incompleteBody;
  private volatile int status;
  private volatile int policyVersion = 11;
  private volatile boolean serviceRemoved;
  private final List<String> tagPolls = new ArrayList<>();

  private synchronized void reply(HttpExchange request) throws IOException {
    String path = request.getRequestURI().getPath();
    String query = request.getRequestURI().getRawQuery();
    int code = 200;
    String result = "{}";
    if (path.contains("/policies/download/")) {
      if (serviceRemoved) {
        code = 404;
        result = "\"RANGER_ERROR_SERVICE_NOT_FOUND: ServiceName=gpdb_dev\"";
      } else if (Arrays.asList(query.split("&")).contains("lastKnownVersion=" + policyVersion)) {
        code = 304;
      } else {
        result = policies.deepCopy().put("policyVersion", policyVersion).toString();
      }
    } else if (path.contains("/tags/download/")) {
      code = status;
      tagPolls.add(code + " " + query);
      result =
          code == 200
              ? (tagBody == null ? tags.toString() : tagBody)
              : code == 404
                  ? "\"RANGER_ERROR_SERVICE_NOT_FOUND: ServiceName=gpdb_dev\""
                  : "{\"status\":\"unavailable\"}";
    } else if (path.contains("/roles/") || path.contains("/users/")) {
      code = 304;
    } else {
      System.out.println("TAG-HTTP unexpected endpoint " + path);
      code = 404;
    }
    request.getResponseHeaders().set("Content-Type", "application/json");
    byte[] bytes = result.getBytes(StandardCharsets.UTF_8);
    int length = bytes.length;
    if (incompleteBody && path.contains("/tags/download/") && code == 200) length += 5;
    request.sendResponseHeaders(code, code == 304 || code == 204 ? -1 : length);
    if (code != 304 && code != 204) request.getResponseBody().write(bytes);
    request.close();
  }

  private synchronized void checkTagPoll(int start, int code, int version) {
    assertTrue(
        "missing tag GET for "
            + code
            + "/"
            + version
            + ": "
            + tagPolls.subList(start, tagPolls.size()),
        tagPolls.subList(start, tagPolls.size()).stream()
            .anyMatch(
                poll ->
                    poll.startsWith(code + " ")
                        && Arrays.asList(poll.substring(poll.indexOf(' ') + 1).split("&"))
                            .contains("lastKnownVersion=" + version)));
  }

  private long policy(RangerAuthzPlugin plugin, String table) throws Exception {
    ObjectNode req = mapper.createObjectNode();
    req.putObject("user").put("name", "fixture_reader");
    ObjectNode access = req.putObject("access");
    access.putObject("resource").put("name", "table:lab/public/" + table);
    access.putArray("permissions").add("select");
    req.putObject("context")
        .put("serviceName", SERVICE)
        .put("accessTime", 1738368000000L)
        .putObject("additionalInfo");
    JsonNode result =
        mapper.valueToTree(
            plugin.authorize(mapper.treeToValue(req, RangerAuthzRequest.class), null));
    long id = result.at("/permissions/select/access/policy/id").asLong(-9);
    assertEquals(id == 101 || id == 202 ? "ALLOW" : "DENY", result.path("decision").asText());
    return id;
  }

  @Test
  public void conditionalTagDownloads() throws Exception {
    ObjectNode fixture =
        (ObjectNode) mapper.readTree(Path.of("/fixtures/greenplum_tags.json").toFile());
    policies = fixture.deepCopy();
    // RangerServiceDefHelper caches resource hierarchies by type name and
    // updateTime across plugin instances in this JVM.
    for (String path : Arrays.asList("/serviceDef", "/tagPolicies/serviceDef")) {
      ((ObjectNode) policies.at(path)).put("updateTime", "2025-07-19T00:00:00Z");
    }
    tags = policies.remove("serviceTags");
    policies.remove("tests");
    var enricher =
        ((ObjectNode) policies.get("serviceDef")).putArray("contextEnrichers").addObject();
    enricher
        .put("name", "TagEnricher")
        .put("enricher", "org.apache.ranger.plugin.contextenricher.RangerTagEnricher");
    enricher
        .putObject("enricherOptions")
        .put(
            "tagRetrieverClassName",
            "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever");
    var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    http.createContext("/", this::reply);
    http.start();
    Path cache = Files.createTempDirectory("tag-rest-cache");
    Properties config = new Properties();
    String prefix = "ranger.plugin.greenplum.";
    config.setProperty(
        prefix + "policy.rest.url", "http://127.0.0.1:" + http.getAddress().getPort());
    config.setProperty(prefix + "policy.cache.dir", cache.toString());
    config.setProperty(prefix + "policy.pollIntervalMs", "3600000");
    config.setProperty(prefix + "policy.rest.client.connection.timeoutMs", "2000");
    config.setProperty(prefix + "policy.rest.client.read.timeoutMs", "2000");
    config.setProperty(prefix + "policy.rest.client.retry.attempts", "1");
    config.setProperty("ranger.authz.audit.is.enabled", "false");
    try {
      for (int coldStatus : new int[] {304, 403, 500}) {
        status = coldStatus;
        int start = tagPolls.size();
        Path freshCache = Files.createDirectory(cache.resolve("cold-" + coldStatus));
        Properties fresh = new Properties();
        fresh.putAll(config);
        fresh.setProperty(prefix + "policy.cache.dir", freshCache.toString());
        var plugin = new RangerAuthzPlugin("greenplum", SERVICE, "gpboot", fresh);
        try {
          assertEquals(101, policy(plugin, "plain"));
          assertEquals(-1, policy(plugin, "unconfigured"));
          assertEquals(101, policy(plugin, "held"));
          assertEquals(-1, policy(plugin, "published"));
          checkTagPoll(start, status, -1);
          Path tagCache = freshCache.resolve("gpboot_gpdb_dev_tag.json");
          assertEquals(11, plugin.getPlugin().getPoliciesVersion());
          assertFalse(Files.exists(tagCache));
          System.out.println(
              "TAG-HTTP cold="
                  + status
                  + " policyVersion="
                  + plugin.getPlugin().getPoliciesVersion()
                  + " plain=101 held=101 published=-1 disk="
                  + Files.exists(tagCache));
          status = 200;
          start = tagPolls.size();
          plugin.getPlugin().refreshPoliciesAndTags();
          checkTagPoll(start, status, -1);
          assertEquals(203, policy(plugin, "held"));
          assertEquals(202, policy(plugin, "published"));
          assertEquals(7, mapper.readTree(tagCache.toFile()).path("tagVersion").asInt());
        } finally {
          plugin.cleanup();
        }
      }
      status = 200;
      var plugin = new RangerAuthzPlugin("greenplum", SERVICE, "gpboot", config);
      try {
        assertEquals(203, policy(plugin, "held"));
        assertEquals(101, policy(plugin, "plain"));
        Path savedFile = cache.resolve("gpboot_gpdb_dev_tag.json");
        assertEquals(7, mapper.readTree(savedFile.toFile()).path("tagVersion").asInt());
        for (int warmStatus : new int[] {304, 403, 404, 500, 204}) {
          status = warmStatus;
          int start = tagPolls.size();
          plugin.getPlugin().refreshPoliciesAndTags();
          checkTagPoll(start, status, 7);
          assertEquals(203, policy(plugin, "held"));
          assertEquals(101, policy(plugin, "plain"));
          assertEquals(-1, policy(plugin, "unconfigured"));
          assertEquals(7, mapper.readTree(savedFile.toFile()).path("tagVersion").asInt());
          System.out.println(
              "TAG-HTTP warm="
                  + status
                  + " policyVersion="
                  + plugin.getPlugin().getPoliciesVersion()
                  + " plain=101 held=203");
        }
        status = 500;
        policyVersion = 12;
        int start = tagPolls.size();
        plugin.getPlugin().refreshPoliciesAndTags();
        checkTagPoll(start, status, -1);
        assertEquals(12, plugin.getPlugin().getPoliciesVersion());
        assertEquals(203, policy(plugin, "held"));
        System.out.println("TAG-HTTP changed policy=12 held=203");

        // Revoke the resource grant for plain while the tag endpoint returns an
        // unreadable document. The previous tag grant and deny both remain live.
        var tableValues = (ArrayNode) policies.at("/policies/0/resources/table/values");
        assertEquals("plain", tableValues.get(0).asText());
        tableValues.remove(0);
        status = 200;
        tagBody = "{\"tagVersion\":";
        for (boolean truncated : new boolean[] {false, true}) {
          incompleteBody = truncated;
          policyVersion++;
          start = tagPolls.size();
          plugin.getPlugin().refreshPoliciesAndTags();
          checkTagPoll(start, status, -1);
          assertEquals(policyVersion, plugin.getPlugin().getPoliciesVersion());
          assertEquals(-1, policy(plugin, "plain"));
          assertEquals(203, policy(plugin, "held"));
          assertEquals(202, policy(plugin, "published"));
          assertEquals(7, mapper.readTree(savedFile.toFile()).path("tagVersion").asInt());
          System.out.println("TAG-HTTP unreadable truncated=" + truncated
              + " policyVersion=" + policyVersion + " plain=-1 held=203 published=202 cache=7");
        }
        tagBody = null;
        incompleteBody = false;
      } finally {
        plugin.cleanup();
      }
      for (int cachedStatus : new int[] {304, 403, 500}) {
        status = cachedStatus;
        int start = tagPolls.size();
        var restored = new RangerAuthzPlugin("greenplum", SERVICE, "gpboot", config);
        try {
          assertEquals(203, policy(restored, "held"));
          assertEquals(-1, policy(restored, "unconfigured"));
          assertEquals(-1, policy(restored, "plain"));
          assertEquals(202, policy(restored, "published"));
          checkTagPoll(start, status, -1);
          System.out.println("TAG-HTTP restart=" + status + " held=203");
        } finally {
          restored.cleanup();
        }
      }
      status = 304;
      var removed = new RangerAuthzPlugin("greenplum", SERVICE, "gpboot", config);
      try {
        tags = mapper.createObjectNode().put("serviceName", SERVICE).put("tagVersion", 8);
        status = 200;
        removed.getPlugin().refreshPoliciesAndTags();
        assertEquals(101, policy(removed, "held"));
        assertEquals(-1, policy(removed, "unconfigured"));
        assertEquals(
            8,
            mapper
                .readTree(cache.resolve("gpboot_gpdb_dev_tag.json").toFile())
                .path("tagVersion")
                .asInt());
        System.out.println("TAG-HTTP full-empty version=8 held=101");
        serviceRemoved = true;
        removed.getPlugin().refreshPoliciesAndTags();
        System.out.println(
            "TAG-HTTP serviceRemoved policyVersion="
                + removed.getPlugin().getPoliciesVersion()
                + " tagFileExists="
                + Files.exists(cache.resolve("gpboot_gpdb_dev_tag.json")));
        assertEquals(-1, removed.getPlugin().getPoliciesVersion());
        assertTrue(Files.exists(cache.resolve("gpboot_gpdb_dev_tag.json")));
      } finally {
        removed.cleanup();
      }
      assertFalse(tagPolls.isEmpty());
      for (String row : tagPolls) System.out.println("TAG-POLL " + row);
    } finally {
      http.stop(0);
    }
  }
}
