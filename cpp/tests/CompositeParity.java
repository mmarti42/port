package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.apache.ranger.plugin.model.RangerPolicy;

import java.util.ArrayList;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

final class CompositeParity {
    private static final Gson JSON = new Gson();

    static void run(GreenplumParity runner) throws Exception {
        JsonObject corpus = runner.read("greenplum_composite.json");
        JsonObject snapshot = GreenplumParity.accessWithType(corpus, RangerPolicy.POLICY_TYPE_ACCESS);
        List<GreenplumParity.Query> cases = GreenplumParity.fixtureQueries(corpus);
        runner.compare("composite/fixture", snapshot, cases, false);

        JsonObject original = cases.get(0).request();
        List<GreenplumParity.Query> requests = new ArrayList<>();
        List<List<List<String>>> groupings = List.of(
                List.of(), List.of(List.of("select", "update")), List.of(List.of("select"), List.of("update")),
                List.of(List.of("insert", "select"), List.of("update", "insert")),
                List.of(List.of("update"), List.of("unknown")), List.of(List.of()),
                List.of(List.of("select"), List.of("select", "select")));
        List<List<String>> exemptions = List.of(List.of(), List.of("update", "unknown"), List.of("insert", "select", "update", "unknown"));
        for (String user : List.of("alice", "bob")) {
            for (String outer : List.of("_any", "", "select", "unknown")) {
                for (String database : List.of("reports", "warehouse")) {
                    for (boolean ignoreDescendant : List.of(true, false)) {
                        for (var groups : groupings) {
                            for (var exempt : exemptions) {
                                JsonObject request = original.deepCopy();
                                request.addProperty("user", user);
                                request.addProperty("accessType", outer);
                                request.addProperty("isDescendantDenyIgnored", ignoreDescendant);
                                request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("database", database);
                                JsonObject context = new JsonObject();
                                context.add("ALLACCESSTYPES", JSON.toJsonTree(List.of("update", "insert", "select", "unknown", "update")));
                                context.add("ALLACCESSTYPEGROUPS", JSON.toJsonTree(groups));
                                context.add("IGNOREIFNOTDENIEDACCESSTYPES", JSON.toJsonTree(exempt));
                                request.add("context", context);
                                requests.add(new GreenplumParity.Query("group " + requests.size(), request));
                            }
                        }
                    }
                }
            }
        }
        runner.compare("composite/groups", snapshot, requests, false);

        // All the extra members have the same Java String hash. The enclosing
        // HashSet treeifies, and the decision still has a unique policy origin.
        List<GreenplumParity.Query> collisions = new ArrayList<>();
        for (int count : List.of(8, 11, 12, 16, 32)) {
            for (String access : List.of("select", "update")) {
                var groups = new ArrayList<List<String>>();
                for (int i = 0; i < count; ++i) {
                    var name = new StringBuilder();
                    for (int bit = 0; bit < 5; ++bit) name.append((i & (1 << bit)) == 0 ? "Aa" : "BB");
                    groups.add(List.of(access, name.toString()));
                }
                for (String user : List.of("alice", "bob")) {
                    var request = original.deepCopy();
                    request.addProperty("user", user);
                    request.addProperty("accessType", access);
                    request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("database", "reports");
                    var context = new JsonObject();
                    context.add("ALLACCESSTYPES", JSON.toJsonTree(List.of(access)));
                    context.add("ALLACCESSTYPEGROUPS", JSON.toJsonTree(groups));
                    request.add("context", context);
                    collisions.add(new GreenplumParity.Query(access + "/" + user + "/" + count, request));
                }
            }
        }
        runner.compare("composite/treeified-groups", snapshot, collisions, false);

        JsonObject hierarchy = runner.read("greenplum_access.json");
        List<GreenplumParity.Query> descendants = new ArrayList<>();
        for (String outer : List.of("_any", "", "select")) {
            for (String scope : List.of("SELF", "SELF_OR_DESCENDANTS")) {
                for (boolean ignore : List.of(true, false)) {
                    JsonObject request = GreenplumParity.fixtureQueries(hierarchy).get(0).request();
                    request.addProperty("accessType", outer);
                    request.addProperty("resourceMatchingScope", scope);
                    request.addProperty("isDescendantDenyIgnored", ignore);
                    request.getAsJsonObject("resource").getAsJsonObject("elements").remove("table");
                    descendants.add(new GreenplumParity.Query("descendant " + descendants.size(), request));
                }
            }
        }
        runner.compare("composite/descendants", hierarchy, descendants, false);

        JsonObject scripts = JsonParser.parseString(Files.readString(Path.of("/cpp/tests/js-scope.json"))).getAsJsonObject();
        GreenplumParity.Query applicable = GreenplumParity.fixtureQueries(scripts).get(0);
        List<GreenplumParity.Query> quarantine = new ArrayList<>();
        for (String key : List.of("ALLACCESSTYPES", "ALLACCESSTYPEGROUPS", "IGNOREIFNOTDENIEDACCESSTYPES", "_any", "empty")) {
            JsonObject request = applicable.request().deepCopy();
            JsonObject context = new JsonObject();
            request.addProperty("accessType", key.equals("_any") ? "_any" : "insert");
            if (key.equals("empty")) {
                request.addProperty("accessType", "select");
                context.add("ALLACCESSTYPES", JSON.toJsonTree(List.of()));
            } else if (key.equals("ALLACCESSTYPEGROUPS")) {
                context.add(key, JSON.toJsonTree(List.of(List.of("select", "insert"))));
            } else if (!key.equals("_any")) {
                context.add(key, JSON.toJsonTree(List.of("select")));
            }
            request.add("context", context);
            quarantine.add(new GreenplumParity.Query("script in " + key, request, applicable.contract(), null));
        }
        runner.compare("composite/javascript", scripts, quarantine, false);
    }
}
