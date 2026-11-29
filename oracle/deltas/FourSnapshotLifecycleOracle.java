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
import java.util.*;
import java.util.concurrent.*;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher;
import org.apache.ranger.plugin.policyengine.*;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.DownloadTrigger;

/** Real Admin retrievers and a single live Greenplum embedded plugin, followed by a cache restart. */
public final class FourSnapshotLifecycleOracle {
  private static final ObjectMapper JSON = new ObjectMapper();
  private final Path dir;
  private final JsonNode suite;
  private JsonNode phase;
  private final Map<String, Set<Integer>> replies = new TreeMap<>();
  private final List<String> userPolls = new ArrayList<>();

  private FourSnapshotLifecycleOracle(Path input) throws Exception {
    dir = Files.isDirectory(input) ? input : input.getParent();
    suite = JSON.readTree(dir.resolve("suite.json").toFile());
    if (!Files.isDirectory(input)) {
      ((ObjectNode) suite).setAll((ObjectNode) JSON.readTree(input.toFile()));
    }
  }

  private enum Document {
    POLICIES("policies", "p", "lastKnownVersion", "/policies/download/"),
    ROLES("roles", "r", "lastKnownRoleVersion", "/roles/"),
    TAGS("tags", "t", "lastKnownVersion", "/tags/"),
    USERS("userStore", "u", "lastKnownUserStoreVersion", "/xusers/");

    final String key, file, versionParam, path;
    Document(String key, String file, String versionParam, String path) {
      this.key = key; this.file = file; this.versionParam = versionParam; this.path = path;
    }
  }

  private synchronized void reply(HttpExchange http) throws IOException {
    try {
      Document doc = Arrays.stream(Document.values()).filter(d -> http.getRequestURI().getPath().contains(d.path))
          .findFirst().orElseThrow(() -> new IOException("Unexpected endpoint " + http.getRequestURI()));
      int version = phase.get(doc.key).asInt();
      boolean unchanged = Arrays.asList(http.getRequestURI().getRawQuery().split("&"))
          .contains(doc.versionParam + "=" + version);
      int status = doc == Document.USERS && phase.has("userStatus") ? phase.get("userStatus").asInt()
          : doc == Document.TAGS && phase.has("tagError") ? phase.get("tagError").asInt()
          : unchanged || phase.path("restart").asBoolean() ? 304 : 200;
      if (doc == Document.USERS) {
        if (!replies.containsKey("policies")) throw new AssertionError("User poll before policy response " + phase.get("id"));
        String known = Arrays.stream(http.getRequestURI().getRawQuery().split("&"))
            .filter(k -> k.startsWith(doc.versionParam + "=")).findFirst().orElseThrow();
        // The HTTP client may retry an error. Compare retriever versions and
        // transitions, independently of the configured transport retry count.
        String observation = known.substring(known.indexOf('=') + 1) + "/" + status;
        userPolls.add(observation);
      }
      replies.computeIfAbsent(doc.key, k -> new TreeSet<>()).add(status);
      byte[] body = status == 200 ? Files.readAllBytes(dir.resolve(doc.file + version + ".json"))
          : "{\"status\":\"unavailable\"}".getBytes(StandardCharsets.UTF_8);
      http.getResponseHeaders().set("Content-Type", "application/json");
      http.sendResponseHeaders(status, status == 304 ? -1 : body.length);
      if (status != 304) http.getResponseBody().write(body);
    } finally {
      http.close();
    }
  }

  // Policy refresh drives roles and tags. UserStore has its own scheduled queue;
  // triggering that genuine worker here removes timer races from the fixture.
  private static void pollUser(RangerBasePlugin plugin) throws Exception {
    var enricher = Objects.requireNonNull(plugin.getUserStoreEnricher(), "UserStore enricher");
    var field = RangerUserStoreEnricher.class.getDeclaredField("userStoreDownloadQueue");
    field.setAccessible(true);
    @SuppressWarnings("unchecked")
    var queue = (BlockingQueue<DownloadTrigger>) field.get(enricher);
    DownloadTrigger trigger = new DownloadTrigger();
    queue.put(trigger);
    trigger.waitForCompletion();
  }

  private JsonNode authorize(RangerAuthzPlugin plugin, JsonNode query) throws Exception {
    ObjectNode req = JSON.createObjectNode().put("requestId", query.get("id").asText());
    req.putObject("user").put("name", query.get("user").asText()).putArray("groups");
    var access = req.putObject("access");
    access.putObject("resource").set("name", query.get("resource"));
    access.putArray("permissions").add(query.get("permission"));
    req.putObject("context").put("serviceName", suite.get("service").asText())
        .put("accessTime", suite.get("accessTime").asLong()).putObject("additionalInfo");
    return JSON.valueToTree(plugin.authorize(JSON.treeToValue(req, RangerAuthzRequest.class), null));
  }

  // Pin the actual engine used by the plugin before replacement. The held
  // check is a native ACCESS evaluation of a direct grant with a prepared
  // request, separate from the public embedded result and its wire shape.
  private record Held(RangerPolicyEngine engine, RangerAccessRequestImpl request) {
    static Held capture(RangerBasePlugin plugin, JsonNode query, long time) throws Exception {
      var access = RangerBasePlugin.class.getDeclaredMethod("getPolicyEngine");
      access.setAccessible(true);
      var engine = (RangerPolicyEngine) access.invoke(plugin);
      String[] path = query.get("resource").asText().substring("table:".length()).split("/");
      var resource = new RangerAccessResourceImpl(Map.of("database", path[0], "schema", path[1], "table", path[2]));
      resource.setServiceDef(plugin.getServiceDef());
      var req = new RangerAccessRequestImpl(resource, query.get("permission").asText(), query.get("user").asText(), Set.of(), Set.of());
      req.setAccessTime(new Date(time));
      return new Held(engine, req);
    }
    ObjectNode evaluate() {
      var result = engine.evaluatePolicies(request, 0, null);
      return JSON.createObjectNode().put("engineVersion", engine.getPolicyVersion())
          .put("allowed", result.getIsAllowed()).put("policyId", result.getPolicyId())
          .put("policyVersion", result.getPolicyVersion());
    }
  }

  private ArrayNode run() throws Exception {
    HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    http.createContext("/", this::reply);
    http.start();
    Properties config = new Properties();
    String prefix = "ranger.plugin.greenplum.";
    config.setProperty(prefix + "policy.rest.url", "http://127.0.0.1:" + http.getAddress().getPort());
    config.setProperty(prefix + "policy.cache.dir", Files.createTempDirectory("gp-four").toString());
    config.setProperty(prefix + "policy.pollIntervalMs", "3600000");
    config.setProperty(prefix + "policy.rest.client.retry.attempts", "1");
    config.setProperty("ranger.authz.audit.is.enabled", "false");
    RangerAuthzPlugin embedded = null;
    Held held = null;
    var observations = JSON.createArrayNode();
    try {
      for (var step : suite.get("stages")) {
        if (step.path("restart").asBoolean()) {
          embedded.cleanup();
          embedded = null;
          held = null;
        }
        synchronized (this) { phase = step; replies.clear(); userPolls.clear(); }
        if (embedded == null) {
          embedded = new RangerAuthzPlugin("greenplum", suite.get("service").asText(), "foursnap", config);
        } else {
          embedded.getPlugin().refreshPoliciesAndTags();
        }
        var plugin = embedded.getPlugin();
        List<String> before;
        synchronized (this) { before = List.copyOf(userPolls); }
        pollUser(plugin);
        var row = observations.addObject().put("id", step.get("id").asText());
        if (suite.path("recordUserPolls").asBoolean()) {
          synchronized (this) {
            row.set("initUserPoll", JSON.valueToTree(distinctPolls(before)));
            row.set("scheduledUserPoll", JSON.valueToTree(distinctPolls(userPolls.subList(before.size(), userPolls.size()))));
          }
        }
        row.putObject("versions").put("policies", plugin.getPoliciesVersion()).put("roles", plugin.getRolesVersion())
            .put("tags", plugin.getTagsVersion()).put("userStore", plugin.getUserStoreVersion());
        var results = row.putObject("responses");
        for (var query : suite.get("queries")) {
          results.set(query.get("id").asText(), authorize(embedded, query));
          if (query.get("id").equals(step.get("captureHeld"))) {
            held = Held.capture(plugin, query, suite.get("accessTime").asLong());
          }
        }
        if (held != null) row.set("held", held.evaluate());
        synchronized (this) {
          for (Document d : Document.values()) {
            if (!replies.containsKey(d.key)) throw new AssertionError(step.get("id") + " no Admin GET for " + d.key);
          }
          System.out.println("FOUR_SNAPSHOT_ADMIN " + step.get("id") + " " + replies + " " + row.get("versions"));
          if (step.has("tagError")) assertTrue(replies.get("tags").contains(step.get("tagError").asInt()));
          if (step.path("restart").asBoolean() || step.get("id").asText().equals("S02-not-modified")) {
            for (var codes : replies.values()) assertEquals(Set.of(304), codes);
          }
        }
      }
    } finally {
      if (embedded != null) embedded.cleanup();
      http.stop(0);
    }
    return observations;
  }

  private static List<String> distinctPolls(List<String> polls) {
    List<String> transitions = new ArrayList<>();
    for (var poll : polls) {
      if (transitions.isEmpty() || !transitions.get(transitions.size() - 1).equals(poll)) transitions.add(poll);
    }
    return transitions;
  }

  public static void main(String[] args) throws Exception {
    Path dir = Path.of(args[0]);
    // The genuine worker's completion latch has no timeout of its own.
    ExecutorService job = Executors.newSingleThreadExecutor(r -> { var t = new Thread(r); t.setDaemon(true); return t; });
    ArrayNode rows;
    try {
      rows = job.submit(() -> new FourSnapshotLifecycleOracle(dir).run()).get(60, TimeUnit.SECONDS);
    } finally {
      job.shutdownNow();
    }
    JSON.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[1]).toFile(), rows);
    if (args.length == 2) {
      Path expected = Files.isDirectory(dir) ? dir.resolve("java.json") : dir.resolveSibling("java-" + dir.getFileName());
      assertEquals(JSON.readTree(expected.toFile()), JSON.readTree(JSON.writeValueAsBytes(rows)));
    } else if (args.length != 3 || !args[2].equals("--record")) {
      throw new IllegalArgumentException("directory output [--record]");
    }
    System.out.println("FOUR_SNAPSHOT_LIFECYCLE " + rows.size() + " phases");
  }
}
