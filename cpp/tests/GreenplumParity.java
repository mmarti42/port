package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.model.RangerPolicy;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.apache.ranger.plugin.util.ServicePolicies;

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;

/** Evaluates each native request in the release Ranger engine and the C++ test executable. */
public final class GreenplumParity {
    private static final Gson JSON = new com.google.gson.GsonBuilder().serializeNulls().create();
    private static final DateTimeFormatter RANGER_TIME =
            DateTimeFormatter.ofPattern("yyyyMMdd-HH:mm:ss.SSSZ").withZone(ZoneOffset.UTC);
    private final String executable;
    private final Path fixtures;
    private final Path work;
    private int javaDecisions;
    private int javaAcls;
    private int scriptAcls;
    private long configRevision;
    private int disabledScriptDecisions;
    private int mismatches;

    record Query(String name, JsonObject request, JsonObject contract, Boolean expectedAllowed) {
        Query(String name, JsonObject request) { this(name, request, null, null); }
    }

    GreenplumParity(String executable, Path fixtures, Path work) {
        this.executable = executable;
        this.fixtures = fixtures;
        this.work = work;
    }

    public static void main(String[] args) throws Exception {
        GreenplumParity runner = new GreenplumParity(args[0], Path.of(args[1]), Path.of(args[2]));
        TestPolicyEngine.setUpBeforeClass();  // Upstream native request/resource Gson adapters.
        runner.run();
    }

    private void run() throws Exception {
        String cohort = System.getenv("RANGER_CPP_PARITY_SUITE");
        if (cohort != null && !cohort.isBlank()) {
            switch (cohort) {
                case "identity" -> IdentityParity.run(this);
                case "utf16" -> Utf16PatternParity.decisions(this);
                case "subjects" -> subjectNames();
                case "conditions" -> ConditionsParity.run(this);
                case "geo" -> GeoParity.run(this);
                case "enrichers" -> EnricherOptionsParity.run(this);
                case "scope" -> ResourceScopeParity.run(this);
                case "matchers" -> apacheResourceMatchers();
                case "hierarchies" -> apachePolicyResourceMatchers();
                case "stock" -> apacheSqlPolicies();
                case "tokens" -> TokenParity.run(this);
                case "zones" -> ZoneOrderParity.run(this);
                case "acl" -> ACLParity.run(this);
                case "interactions" -> InteractionParity.run(this);
                case "tags" -> TagParity.run(this);
                case "transforms" -> TransformParity.run(this);
                case "audit" -> AuditParity.run(this);
                case "cache" -> CacheParity.run(this);
                case "composite" -> CompositeParity.run(this);
                default -> throw new IllegalArgumentException("Unknown parity suite " + cohort);
            }
            report();
            return;
        }
        CompositeParity.run(this);
        AuditParity.run(this);
        CacheParity.run(this);
        ACLParity.run(this);
        InteractionParity.run(this);
        JsonObject access = read("greenplum_access.json");
        List<Query> basics = fixtureQueries(access);
        JsonObject unknown = basics.get(0).request().deepCopy();
        unknown.addProperty("accessType", "unlisted-privilege");
        basics.add(new Query("Unknown privilege on a matched resource", unknown));
        compare("greenplum_access", access, basics, false);
        JsonObject fallback = access.deepCopy();
        fallback.add("pluginConfig", JSON.toJsonTree(Map.of("ranger.plugin.greenplum.is.fallback.supported", true)));
        compare("native-fallback-enabled", fallback, basics, false);
        JsonObject metadata = access.deepCopy();
        var metadataPolicy = metadata.getAsJsonArray("policies").get(0).getAsJsonObject();
        metadataPolicy.addProperty("zoneName", "exported-zone");
        metadataPolicy.getAsJsonObject("resources").getAsJsonObject("table").addProperty("displayName", "Orders");
        compare("native-resource-policy-metadata", metadata, basics, false);
        ConditionsParity.run(this);
        GeoParity.run(this);
        EnricherOptionsParity.run(this);
        ResourceScopeParity.run(this);
        IdentityParity.run(this);
        Utf16PatternParity.decisions(this);
        subjectNames();
        TokenParity.run(this);
        ZoneOrderParity.run(this);

        JsonObject zoned = read("zones/greenplum_zones.json");
        zoned.remove("tagPolicies");
        zoned.remove("serviceTags");
        compare("security-zones/resource-only", zoned, fixtureQueries(zoned), false);
        TagParity.run(this);

        JsonObject empty = access.deepCopy();
        empty.add("policies", new JsonArray());
        compare("empty", empty, basics, false);

        JsonObject matchers = read("greenplum_matchers.json");
        compare("greenplum_matchers", matchers, fixtureQueries(matchers), false);
        JsonObject order = read("greenplum_evaluator_order.json");
        JsonObject accessOrder = accessWithType(order, RangerPolicy.POLICY_TYPE_ACCESS);
        compare("greenplum_evaluator_order/access", accessOrder, fixtureQueries(accessOrder), false);
        TransformParity.run(this);

        for (String profile : List.of("object-rights-http", "object-rights-http/isolated",
                "object-rights-http/implied", "resource-folding", "resource-sets")) {
            JsonObject snapshot = read(profile + "/policies.json");
            compare(profile, snapshot, wireQueries(profile, snapshot, false), false);
            if (Files.exists(fixtures.resolve(profile + "/roles.json"))) {
                snapshot.add("roles", read(profile + "/roles.json"));
                compare(profile + "/installed-roles", snapshot, wireQueries(profile, snapshot, false), false);
            }
        }
        JsonObject paths = accessWithType(read("resource-paths/policies.json"), RangerPolicy.POLICY_TYPE_ACCESS);
        List<Query> pathQueries = wireQueries("resource-paths", paths, true);
        if (pathQueries.size() != 83) throw new AssertionError("Unexpected resource-paths ACCESS cohort");
        compare("resource-paths/access", paths, pathQueries, false);
        auditModes();

        JsonObject priorities = read("priority-exceptions/policies.json");
        compare("priority-exceptions", priorities, priorityQueries(priorities), false);

        // The C++ profile disables scripts. These are contract checks, outside Java parity.
        JsonObject scripts = read("greenplum_programs.json");
        compare("javascript-disabled", scripts, fixtureQueries(scripts), true);
        JsonObject mixed = scriptScopeFixture();
        compare("javascript-scope", mixed, fixtureQueries(mixed), false);
        conditionAndIdentityVariants(mixed);
        checkRejectedInputs(access, order, basics.get(0));
        apacheResourceMatchers();
        apachePolicyResourceMatchers();
        apacheSqlPolicies();

        report();
    }

    private void report() {
        if (javaAcls + scriptAcls > 0) System.out.printf("Compared %d full ACLs with Ranger 2.9.0. Checked %d script ACLs.%n", javaAcls, scriptAcls);
        System.out.printf("Compared %d decisions with Ranger 2.9.0. Checked %d JavaScript refusals. Mismatches: %d%n",
                javaDecisions, disabledScriptDecisions, mismatches);
        if (mismatches != 0) throw new AssertionError("C++ decision mismatch");
    }

    void addAclCounts(int reference, int scripts) {
        javaAcls += reference;
        scriptAcls += scripts;
    }

    void addZoneComparisons(int count) { javaDecisions += count; }

    JsonObject read(String file) throws IOException {
        if (file.endsWith(".gz")) {
            try (var reader = new InputStreamReader(new GZIPInputStream(Files.newInputStream(fixtures.resolve(file))),
                    StandardCharsets.UTF_8)) {
                return JSON.fromJson(reader, JsonObject.class);
            }
        }
        return JsonParser.parseString(Files.readString(fixtures.resolve(file))).getAsJsonObject();
    }

    JsonArray readArray(String file) throws IOException {
        return JsonParser.parseString(Files.readString(fixtures.resolve(file))).getAsJsonArray();
    }

    static JsonObject scriptScopeFixture() throws IOException {
        try (var stream = GreenplumParity.class.getResourceAsStream("/js-scope.json")) {
            if (stream == null) throw new IOException("Missing js-scope.json on the parity classpath");
            return JsonParser.parseReader(new InputStreamReader(stream, StandardCharsets.UTF_8)).getAsJsonObject();
        }
    }

    static List<Query> fixtureQueries(JsonObject document) {
        List<Query> queries = new ArrayList<>();
        for (JsonElement entry : document.getAsJsonArray("tests")) {
            JsonObject test = entry.getAsJsonObject();
            queries.add(new Query(test.get("name").getAsString(), test.getAsJsonObject("request").deepCopy(),
                    test.getAsJsonObject("contract"), null));
        }
        return queries;
    }

    /** Project each selected primary resource and permission onto a separate native ACCESS request. */
    private List<Query> wireQueries(String profile, JsonObject snapshot, boolean splitPermissions) throws IOException {
        Map<String, String> parents = new HashMap<>();
        for (JsonElement entry : snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources")) {
            JsonObject resource = entry.getAsJsonObject();
            if (resource.has("parent")) parents.put(resource.get("name").getAsString(), resource.get("parent").getAsString());
        }
        List<Query> queries = new ArrayList<>();
        String file = Files.isRegularFile(fixtures.resolve(profile + "/http.json")) ? "/http.json" : "/http.json.gz";
        for (JsonElement entry : read(profile + file).getAsJsonArray("cases")) {
            JsonObject test = entry.getAsJsonObject();
            if (!test.get("path").getAsString().equals("/authz/v1/authorize")) continue;
            JsonObject body = JsonParser.parseString(test.get("body").getAsString()).getAsJsonObject();
            JsonObject access = body.getAsJsonObject("access");
            JsonArray permissions = access.getAsJsonArray("permissions");
            if (!splitPermissions && permissions.size() != 1) continue;
            JsonObject request = project(body, parents);
            if (request == null) {
                if (splitPermissions) continue;  // Incomplete fixture paths have no corresponding native resource.
                throw new AssertionError("Incomplete fixture path: " + test.get("name"));
            }
            for (JsonElement permission : permissions) {
                if (!permission.isJsonPrimitive() || !permission.getAsJsonPrimitive().isString()) continue;
                JsonObject individual = request.deepCopy();
                individual.add("accessType", permission);
                queries.add(new Query(test.get("name").getAsString() + "/" + permission.getAsString(), individual));
            }
        }
        return queries;
    }

    static JsonObject project(JsonObject body, Map<String, String> parents) {
        JsonObject access = body.getAsJsonObject("access");
        JsonObject wireResource = access.getAsJsonObject("resource");
        String[] resourceName = wireResource.get("name").getAsString().split(":", 2);
        List<String> keys = new ArrayList<>();
        for (String key = resourceName[0]; key != null; key = parents.get(key)) keys.add(key);
        JsonObject elements = new JsonObject();
        String path = resourceName[1];
        StringBuilder value = new StringBuilder();
        int level = keys.size() - 1;
        // Only the first N-1 unescaped slashes separate hierarchy levels. A leaf may itself contain slashes.
        for (int i = 0; i < path.length(); i++) {
            char ch = path.charAt(i);
            if (ch == '\\' && i + 1 < path.length() && (path.charAt(i + 1) == '/' || path.charAt(i + 1) == '\\')) {
                value.append(path.charAt(++i));
            } else if (ch == '/' && level > 0) {
                elements.addProperty(keys.get(level--), value.toString());
                value.setLength(0);
            } else {
                value.append(ch);
            }
        }
        if (level != 0) return null;
        elements.addProperty(keys.get(0), value.toString());
        JsonObject user = body.getAsJsonObject("user");
        JsonObject request = nativeRequest(user.get("name").getAsString(), user.getAsJsonArray("groups"),
                access.getAsJsonArray("permissions").get(0).getAsString(), elements);
        if (wireResource.has("attributes") && wireResource.getAsJsonObject("attributes").has("OWNER")) {
            request.getAsJsonObject("resource").add("ownerUser", wireResource.getAsJsonObject("attributes").get("OWNER"));
        }
        JsonObject context = body.getAsJsonObject("context");
        if (context.has("accessTime")) request.addProperty("accessTime", RANGER_TIME.format(Instant.ofEpochMilli(context.get("accessTime").getAsLong())));
        return request;
    }

    private void auditModes() throws Exception {
        JsonObject suite = read("audit/modes/inputs.json");
        List<Query> queries = new ArrayList<>();
        for (JsonElement item : suite.getAsJsonArray("requests")) {
            JsonObject body = item.getAsJsonObject();
            queries.add(new Query(body.get("requestId").getAsString(), project(body, Map.of())));
        }
        for (var profile : suite.getAsJsonObject("profiles").entrySet()) {
            JsonObject snapshot = suite.getAsJsonObject("snapshot").deepCopy();
            profile.getValue().getAsJsonObject().entrySet().forEach(field -> snapshot.add(field.getKey(), field.getValue()));
            compare("audit/" + profile.getKey(), snapshot, queries, false);
        }
    }

    private void subjectNames() throws Exception {
        var fixture = read("greenplum_access.json");
        for (String subject : List.of("", "{USER}", "{OWNER}", "member", "{user}", "{owner}")) {
            var snapshot = fixture.deepCopy();
            var policy = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
            var item = policy.getAsJsonArray("policyItems").get(0).getAsJsonObject();
            item.add("users", JSON.toJsonTree(List.of(subject)));
            item.remove("groups");
            var only = new JsonArray();
            only.add(policy);
            snapshot.add("policies", only);
            var queries = new ArrayList<Query>();
            for (String user : List.of("<absent>", "<null>", "", "member", "other"))
                for (String owner : List.of("<absent>", "<null>", "", "member", "other")) {
                    var request = fixtureQueries(fixture).get(0).request();
                    var resource = request.getAsJsonObject("resource");
                    if (user.equals("<absent>")) request.remove("user");
                    else request.addProperty("user", user.equals("<null>") ? (String)null : user);
                    if (owner.equals("<absent>")) resource.remove("ownerUser");
                    else resource.addProperty("ownerUser", owner.equals("<null>") ? (String)null : owner);
                    queries.add(new Query(user + "/" + owner, request));
                }
            compare("subject-names/" + subject, snapshot, queries, false);
        }
        for (String store : List.of("absent", "null", "empty", "users")) {
            for (boolean onlyGroups : List.of(false, true)) {
                var snapshot = fixture.deepCopy();
                snapshot.add("pluginConfig", JSON.toJsonTree(Map.of("ranger.plugin.greenplum.use.rangerGroups", true,
                        "ranger.plugin.greenplum.use.only.rangerGroups", onlyGroups)));
                if (store.equals("null")) snapshot.add("userStore", com.google.gson.JsonNull.INSTANCE);
                if (store.equals("empty")) snapshot.add("userStore", new JsonObject());
                if (store.equals("users")) snapshot.add("userStore", JSON.toJsonTree(Map.of("userGroupMapping",
                        Map.of("member", List.of("registered")))));
                var policies = new JsonArray();
                for (String group : List.of("clients", "registered")) {
                    var policy = fixture.getAsJsonArray("policies").get(0).getAsJsonObject().deepCopy();
                    policy.addProperty("id", policies.size() + 1);
                    var item = policy.getAsJsonArray("policyItems").get(0).getAsJsonObject();
                    item.remove("users");
                    item.add("groups", JSON.toJsonTree(List.of(group)));
                    policy.getAsJsonObject("resources").getAsJsonObject("table").add("values", JSON.toJsonTree(List.of(group)));
                    policies.add(policy);
                }
                snapshot.add("policies", policies);
                var queries = new ArrayList<Query>();
                for (String user : List.of("<null>", "", "member", "other"))
                    for (String table : List.of("clients", "registered")) {
                        var request = fixtureQueries(fixture).get(0).request();
                        request.addProperty("user", user.equals("<null>") ? (String)null : user);
                        request.add("userGroups", JSON.toJsonTree(List.of("clients")));
                        request.getAsJsonObject("resource").getAsJsonObject("elements").addProperty("table", table);
                        queries.add(new Query(user + "/" + table, request));
                    }
                compare("subject-groups/" + store + "/" + onlyGroups, snapshot, queries, false);
            }
        }
    }

    private void apacheSqlPolicies() throws Exception {
        for (String file : List.of("policy_with_additional_resources", "super_user_access", "super_user_groups")) {
            var snapshot = read("../apache/test_policyengine_" + file + ".json");
            // These fixtures use stock Ranger evaluators and SQL resources. Keep
            // their policy items, resource names and queries in the Greenplum projection.
            snapshot.addProperty("serviceName", "gpdb_dev");
            snapshot.getAsJsonObject("serviceDef").addProperty("name", "greenplum");
            var options = new JsonObject();
            for (String option : List.of("users", "groups")) {
                var members = snapshot.getAsJsonArray(option.equals("users") ? "superUsers" : "superGroups");
                if (members != null) {
                    var names = new ArrayList<String>();
                    members.forEach(member -> names.add(member.getAsString()));
                    options.addProperty("ranger.plugin.greenplum.super." + option, String.join(",", names));
                }
            }
            snapshot.add("pluginConfig", options);
            var queries = new ArrayList<Query>();
            for (var entry : snapshot.getAsJsonArray("tests")) {
                var test = entry.getAsJsonObject();
                queries.add(new Query(test.get("name").getAsString(), test.getAsJsonObject("request").deepCopy(),
                                      null, test.getAsJsonObject("result").get("isAllowed").getAsBoolean()));
            }
            compare("apache-sql-policies/" + file, snapshot, queries, false);
        }
    }

    private void apachePolicyResourceMatchers() throws Exception {
        var fixture = read("audit/modes/inputs.json").getAsJsonObject("snapshot");
        for (String file : List.of("test_defaultpolicyresourcematcher", "test_defaultpolicyresourcematcher_quoted")) {
            var input = read("../apache/resourcematcher/" + file + ".json");
            var def = input.getAsJsonObject("serviceDef").deepCopy();
            def.addProperty("name", "greenplum");
            var parents = new HashMap<String, String>();
            for (var entry : def.getAsJsonArray("resources")) {
                var resource = entry.getAsJsonObject();
                parents.put(resource.get("name").getAsString(),
                        resource.has("parent") ? resource.get("parent").getAsString() : "");
            }
            int index = 0;
            for (var entry : input.getAsJsonArray("testCases")) {
                var suite = entry.getAsJsonObject();
                var snapshot = fixture.deepCopy();
                snapshot.add("serviceDef", def.deepCopy());
                var policy = snapshot.getAsJsonArray("policies").get(0).getAsJsonObject();
                policy.add("resources", suite.get("policyResources"));
                policy.getAsJsonArray("policyItems").get(0).getAsJsonObject().add("accesses",
                        JSON.toJsonTree(List.of(Map.of("type", "select", "isAllowed", true))));
                snapshot.getAsJsonArray("policies").remove(1);
                var queries = new ArrayList<Query>();
                for (var row : suite.getAsJsonArray("tests")) {
                    var test = row.getAsJsonObject();
                    var elements = test.getAsJsonObject("resource").getAsJsonObject("elements");
                    // This is the native API for a SQL object in this service definition.
                    // The Apache file also calls the matcher directly with invented resource keys.
                    if (elements.keySet().stream().anyMatch(k -> !parents.containsKey(k) ||
                            !parents.get(k).isEmpty() && !elements.has(parents.get(k)))) continue;
                    for (String scope : List.of("select", "_any", "descendants")) {
                        var request = nativeRequest("reader", null, scope.equals("descendants") ? "select" : scope, elements.deepCopy());
                        if (scope.equals("descendants")) request.addProperty("resourceMatchingScope", "SELF_OR_DESCENDANTS");
                        if (test.has("evalContext")) request.add("context", test.get("evalContext").deepCopy());
                        queries.add(new Query(test.get("name").getAsString() + "/" + scope, request));
                    }
                }
                ++index;
                if (!queries.isEmpty()) compare("apache-policy-resource/" + file + "/" + index, snapshot, queries, false);
            }
        }
    }

    private void apacheResourceMatchers() throws Exception {
        JsonObject base = read("audit/modes/inputs.json").getAsJsonObject("snapshot");
        int originalStaticCount = 0;
        for (String kind : List.of("default", "dynamic", "path", "wildcards_as_delimiters")) {
            JsonArray cases = read("../apache/resourcematcher/test_resourcematcher_" + kind + ".json").getAsJsonArray("testCases");
            originalStaticCount += compareApacheMatchers(kind, cases, base);
        }
        if (originalStaticCount != 180) throw new AssertionError("Unexpected upstream static matcher cohort");
    }

    private int compareApacheMatchers(String kind, JsonArray cases, JsonObject base) throws Exception {
        int suites = 0, originalStaticCount = 0;
        for (JsonElement entry : cases) {
            JsonObject suite = entry.getAsJsonObject();
            JsonObject def = suite.getAsJsonObject("resourceDef");
            boolean originalStatic = kind.equals("default") && !def.getAsJsonObject("matcherOptions").has("replaceTokens");
            JsonObject snapshot = base.deepCopy();
            JsonObject database = snapshot.getAsJsonObject("serviceDef").getAsJsonArray("resources").get(0).getAsJsonObject();
            database.addProperty("excludesSupported", true);
            database.addProperty("recursiveSupported", true);
            database.add("matcher", def.get("matcher"));
            database.add("matcherOptions", def.get("matcherOptions"));
            JsonArray policies = snapshot.getAsJsonArray("policies");
            policies.remove(1);
            policies.get(0).getAsJsonObject().getAsJsonObject("resources").add("database", suite.get("policyResource"));
            List<Query> queries = new ArrayList<>();
            for (JsonElement nested : suite.getAsJsonArray("tests")) {
                JsonObject test = nested.getAsJsonObject(), elements = new JsonObject();
                elements.add("database", test.get("input"));
                JsonObject request = nativeRequest("reader", null, "connect", elements);
                if (test.has("evalContext")) request.add("context", test.get("evalContext").deepCopy());
                // In the complete PDP, the request processor also supplies reserved
                // tokens and the repository can prune a match in its trie.
                queries.add(new Query(test.get("name").getAsString(), request, null,
                        originalStatic ? test.get("result").getAsBoolean() : null));
            }
            compare("apache-matcher/" + kind + "/" + (++suites), snapshot, queries, false);
            if (originalStatic) originalStaticCount += queries.size();
        }
        return originalStaticCount;
    }

    private void conditionAndIdentityVariants(JsonObject mixed) throws Exception {
        List<Query> probes = fixtureQueries(mixed);
        JsonObject implicit = mixed.deepCopy();
        JsonObject def = implicit.getAsJsonObject("serviceDef");
        def.remove("policyConditions");
        def.add("options", JSON.toJsonTree(Map.of("enableImplicitConditionExpression", "true")));
        JsonObject condition = firstCondition(implicit);
        condition.addProperty("type", "_expression");
        compare("implicit-javascript", implicit, List.of(probes.get(0)), false);

        JsonObject blank = mixed.deepCopy();
        blank.getAsJsonArray("policies").remove(1);
        firstCondition(blank).add("values", JSON.toJsonTree(List.of("\u2003")));
        compare("blank-script-source", blank, List.of(new Query("EM SPACE", probes.get(0).request)), false);
        JsonObject template = blank.getAsJsonObject("serviceDef").getAsJsonArray("policyConditions").get(0).getAsJsonObject();
        template.addProperty("evaluator", "org.apache.ranger.plugin.conditionevaluator.RangerScriptTemplateConditionEvaluator");
        template.add("evaluatorOptions", JSON.toJsonTree(Map.of("scriptTemplate", " ")));
        for (String expected : List.of("yes", "no", "FALSE", "other")) {
            firstCondition(blank).add("values", JSON.toJsonTree(List.of(expected)));
            compare("empty-script-template/" + expected, blank, List.of(new Query("reversal", probes.get(0).request)), false);
        }

        JsonObject roles = mixed.deepCopy();
        roles.getAsJsonArray("policies").remove(0);
        JsonObject item = roles.getAsJsonArray("policies").get(0).getAsJsonObject().getAsJsonArray("policyItems").get(0).getAsJsonObject();
        item.remove("groups");
        item.add("roles", JSON.toJsonTree(List.of("analyst")));
        roles.add("serviceConfig", JSON.toJsonTree(Map.of("project-metadata", "copied from Ranger Admin")));
        JsonObject granted = probes.get(0).request.deepCopy();
        granted.add("userRoles", JSON.toJsonTree(List.of("analyst")));
        compare("resolved-roles", roles, List.of(new Query("explicit role", granted, null, true),
                new Query("no role", probes.get(0).request, null, false)), false);
    }

    private static JsonObject firstCondition(JsonObject snapshot) {
        return snapshot.getAsJsonArray("policies").get(0).getAsJsonObject().getAsJsonArray("policyItems")
                .get(0).getAsJsonObject().getAsJsonArray("conditions").get(0).getAsJsonObject();
    }

    private List<Query> priorityQueries(JsonObject snapshot) throws IOException {
        Set<String> tables = new LinkedHashSet<>();
        for (JsonElement entry : snapshot.getAsJsonArray("policies")) {
            JsonObject resources = entry.getAsJsonObject().getAsJsonObject("resources");
            tables.add(resources.getAsJsonObject("table").getAsJsonArray("values").get(0).getAsString());
        }
        JsonObject subjects = read("priority-exceptions/subjects.json");
        List<Query> queries = new ArrayList<>();
        for (String table : tables) {
            JsonObject elements = new JsonObject();
            elements.addProperty("database", "warehouse");
            elements.addProperty("schema", "sales");
            elements.addProperty("table", table);
            for (var subject : subjects.entrySet()) {
                for (String right : List.of("select", "insert")) {
                    JsonObject request = nativeRequest(subject.getKey(), subject.getValue().getAsJsonArray(), right, elements);
                    queries.add(new Query(table + "/" + subject.getKey() + "/" + right, request));
                }
            }
        }
        return queries;
    }

    private static JsonObject nativeRequest(String user, JsonArray groups, String access, JsonObject elements) {
        JsonObject resource = new JsonObject();
        resource.add("elements", elements);
        JsonObject request = new JsonObject();
        request.addProperty("user", user);
        request.add("userGroups", groups == null ? new JsonArray() : groups);
        request.add("resource", resource);
        request.addProperty("accessType", access);
        return request;
    }

    void compare(String name, JsonObject document, List<Query> queries, boolean disableScripts) throws Exception {
        if (queries.isEmpty()) throw new AssertionError("Empty suite " + name);
        JsonObject snapshot = document.deepCopy();
        snapshot.remove("tests");
        if (!snapshot.has("policyVersion")) snapshot.addProperty("policyVersion", 100L);
        for (Query query : queries) {
            if (!query.request.has("accessTime")) query.request.addProperty("accessTime", "20250201-00:00:00.000+0000");
        }
        List<String> actualLines = runCpp(name, snapshot, queries.stream().map(query -> JSON.toJson(query.request)).toList(), 0);
        if (actualLines.size() != queries.size()) {
            throw new AssertionError(name + " expected " + queries.size() + " responses, got " + actualLines.size());
        }
        boolean usesJava = !disableScripts && queries.stream().anyMatch(query -> query.contract == null);
        RangerPolicyEngine engine = usesJava ? javaEngine(work.resolve("snapshot.json")) : null;
        TagParity tagEnricher = usesJava ? TagParity.offlineSource(snapshot) : null;
        int failuresBefore = mismatches;
        for (int i = 0; i < queries.size(); i++) {
            Query query = queries.get(i);
            JsonObject actual = JsonParser.parseString(actualLines.get(i)).getAsJsonObject();
            JsonObject expected;
            if (disableScripts || query.contract != null) {
                expected = disableScripts ? scriptRefusal(snapshot, query.request) : query.contract;
                disabledScriptDecisions++;
            } else {
                expected = javaDecision(engine, tagEnricher, query.request);
                javaDecisions++;
                if (query.expectedAllowed != null && expected.get("isAllowed").getAsBoolean() != query.expectedAllowed) {
                    throw new AssertionError(name + " / " + query.name + " disagreed with its fixture");
                }
            }
            boolean equal = disableScripts || query.contract != null
                    ? expected.entrySet().stream().allMatch(field -> field.getValue().equals(actual.get(field.getKey())))
                    : actual.equals(expected);
            if (!equal) {
                if (mismatches < 15) System.err.printf("%s / %s / request=%s%n  expected %s%n  C++      %s%n",
                        name, query.name, query.request, expected, actual);
                mismatches++;
            }
        }
        System.out.printf("%s: %d decisions, %d mismatches%n", name, queries.size(), mismatches - failuresBefore);
    }

    private List<String> runCpp(String name, JsonObject snapshot, List<String> requests, int expectedExit) throws Exception {
        return runCpp(name, snapshot, requests, expectedExit, false);
    }

    List<String> runCpp(String name, JsonObject snapshot, List<String> requests, int expectedExit, boolean acl) throws Exception {
        // Independent corpora reuse a service name with incompatible hierarchies. Give
        // each installation a distinct revision for RangerServiceDefHelper's JVM cache.
        String revision = Instant.ofEpochSecond(++configRevision).toString();
        snapshot.getAsJsonObject("serviceDef").addProperty("updateTime", revision);
        if (snapshot.has("tagPolicies") && snapshot.get("tagPolicies").isJsonObject())
            snapshot.getAsJsonObject("tagPolicies").getAsJsonObject("serviceDef").addProperty("updateTime", revision);
        Path snapshotFile = work.resolve("snapshot.json");
        Path input = work.resolve("requests.jsonl");
        Path output = work.resolve("decisions.jsonl");
        Path errors = work.resolve("errors.txt");
        Files.writeString(snapshotFile, JavaJsonWriter.wire(JSON.toJson(snapshot)));
        Files.write(input, requests.stream().map(JavaJsonWriter::wire).toList());
        var command = new ArrayList<>(List.of(executable, snapshotFile.toString()));
        if (acl) command.add("--acl");
        Process child = new ProcessBuilder(command)
                .redirectInput(input.toFile()).redirectOutput(output.toFile()).redirectError(errors.toFile()).start();
        if (!child.waitFor(60, TimeUnit.SECONDS)) {
            child.destroyForcibly();
            throw new AssertionError("C++ timed out for " + name);
        }
        var replies = Files.readAllLines(output);
        if (child.exitValue() != expectedExit) {
            for (int i = 0; i < Math.min(requests.size(), replies.size()); ++i)
                if (replies.get(i).startsWith("{\"error\":"))
                    throw new AssertionError(name + " request " + i + " " + requests.get(i) + ": " + replies.get(i));
            throw new AssertionError(name + " expected exit " + expectedExit + ", got " + child.exitValue() + ". " +
                                     Files.readString(errors) + replies.stream().limit(2).toList());
        }
        return replies;
    }

    private void checkRejectedInputs(JsonObject access, JsonObject order, Query valid) throws Exception {
        JsonObject base = access.deepCopy();
        base.remove("tests");
        Map<String, JsonObject> unsupported = new HashMap<>();
        JsonObject delta = base.deepCopy();
        delta.add("policyDeltas", new JsonArray());
        unsupported.put("delta packet supplied instead of a full snapshot", delta);
        JsonObject partialZone = base.deepCopy();
        partialZone.add("securityZones", JSON.toJsonTree(Map.of("sales", Map.of("policyDeltas", List.of()))));
        unsupported.put("partial zone delta in a full snapshot", partialZone);
        JsonObject custom = base.deepCopy();
        custom.getAsJsonObject("serviceDef").add("contextEnrichers", JSON.toJsonTree(List.of(Map.of("enricher", "example.CustomEnricher"))));
        unsupported.put("unavailable custom context enricher", custom);
        for (boolean disableConditions : List.of(false, true)) {
            JsonObject missing = base.deepCopy();
            var policy = missing.getAsJsonArray("policies").get(0).getAsJsonObject();
            policy.add("conditions", JSON.toJsonTree(List.of(Map.of("type", "department-approval", "values", List.of("yes")))));
            missing.add("pluginConfig", JSON.toJsonTree(Map.of(
                    "ranger.plugin.greenplum.policyengine.option.disable.custom.conditions", disableConditions)));
            unsupported.put("undeclared policy condition, disable.custom.conditions=" + disableConditions, missing);
        }
        for (var entry : unsupported.entrySet()) {
            List<String> replies = runCpp(entry.getKey(), entry.getValue(), List.of(JSON.toJson(valid.request)), 2);
            String diagnostic = Files.readString(work.resolve("errors.txt"));
            if (!replies.isEmpty() || diagnostic.isBlank()) {
                throw new AssertionError("Expected snapshot rejection with a diagnostic for " + entry.getKey());
            }
            if (entry.getKey().startsWith("undeclared") && !diagnostic.contains("undeclared policy condition: department-approval"))
                throw new AssertionError("Missing condition name in snapshot diagnostic: " + diagnostic);
        }
        List<String> mixed = new ArrayList<>(List.of("{", JSON.toJson(valid.request), "[]", JSON.toJson(valid.request)));
        for (String option : List.of("fallbackSupported", "isFallbackSupported")) {
            JsonObject invalid = valid.request.deepCopy();
            invalid.addProperty(option, true);
            mixed.add(JSON.toJson(invalid));
            mixed.add(JSON.toJson(valid.request));
        }
        JsonObject scoped = valid.request.deepCopy();
        scoped.add("resourceElementMatchingScopes", JSON.toJsonTree(Map.of("table", "UNKNOWN_SCOPE")));
        mixed.add(JSON.toJson(scoped));
        mixed.add(JSON.toJson(valid.request));
        List<String> replies = runCpp("malformed requests", base, mixed, 1);
        if (replies.size() != mixed.size()) throw new AssertionError("C++ lost requests after invalid input");
        for (int i = 0; i < replies.size(); i++) {
            JsonObject actual = JsonParser.parseString(replies.get(i)).getAsJsonObject();
            if (i % 2 == 0) {
                if (!actual.has("error") || actual.get("error").getAsString().isBlank()) throw new AssertionError(actual);
            } else if (!actual.get("isAllowed").getAsBoolean() || actual.get("policyId").getAsLong() != 101) {
                throw new AssertionError("Failed to recover after invalid request: " + actual);
            }
        }
        System.out.printf("Rejected %d unsupported snapshots. Recovered after %d invalid requests.%n",
                unsupported.size(), mixed.size() / 2);
    }

    static JsonObject accessWithType(JsonObject order, int extraType) {
        JsonObject snapshot = order.deepCopy();
        JsonArray policies = new JsonArray();
        for (JsonElement entry : order.getAsJsonArray("policies")) {
            JsonElement type = entry.getAsJsonObject().get("policyType");
            if (type == null || type.getAsInt() == RangerPolicy.POLICY_TYPE_ACCESS || type.getAsInt() == extraType) {
                policies.add(entry);
            }
        }
        snapshot.add("policies", policies);
        return snapshot;
    }

    RangerPolicyEngine currentJavaEngine() throws IOException { return javaEngine(work.resolve("snapshot.json")); }

    private static RangerPolicyEngine javaEngine(Path snapshotFile) throws IOException {
        JsonObject document = JsonParser.parseString(Files.readString(snapshotFile)).getAsJsonObject();
        ServicePolicies snapshot = JSON.fromJson(document, ServicePolicies.class);
        java.util.Properties properties = new java.util.Properties();
        properties.setProperty("ranger.plugin.greenplum.policyengine.option.disable.tag.retriever", "true");
        properties.setProperty("ranger.plugin.greenplum.policyengine.option.disable.userstore.retriever", "true");
        properties.setProperty("ranger.plugin.greenplum.policyengine.option.disable.policy.refresher", "true");
        if (document.has("pluginConfig")) document.getAsJsonObject("pluginConfig").entrySet()
                .forEach(entry -> properties.setProperty(entry.getKey(), entry.getValue().getAsString()));
        RangerPluginConfig config = new RangerPluginConfig("greenplum", snapshot.getServiceName(), "greenplum", properties);
        // The plugin constructor loads super principals and audit exclusions, as in TestPolicyEngine.
        new org.apache.ranger.plugin.service.RangerBasePlugin(config);
        config.setIsFallbackSupported(config.getBoolean(config.getPropertyPrefix() + ".is.fallback.supported", false));
        RangerRoles roles = document.has("roles") ? JSON.fromJson(document.get("roles"), RangerRoles.class) : new RangerRoles();
        RangerPluginContext context = new RangerPluginContext(config);
        RangerPolicyEngineImpl engine = new RangerPolicyEngineImpl(snapshot, context, roles);
        if (document.has("serviceTags") && !document.get("serviceTags").isJsonNull()) {
            var enrichers = engine.getPolicyEngine().getAllContextEnrichers();
            if (enrichers != null) {
                var assignments = JSON.fromJson(document.get("serviceTags"), org.apache.ranger.plugin.util.ServiceTags.class);
                for (var entry : enrichers)
                    if (entry instanceof org.apache.ranger.plugin.contextenricher.RangerTagEnricher tags)
                        tags.setServiceTags(assignments);
            }
        }
        engine.setUseForwardedIPAddress(config.isUseForwardedIPAddress());
        engine.setTrustedProxyAddresses(config.getTrustedProxyAddresses());
        if (document.has("userStore")) {
            var userStore = JSON.fromJson(document.get("userStore"), RangerUserStore.class);
            context.getAuthContext().setUserStore(userStore);
            var enrichers = engine.getPolicyEngine().getAllContextEnrichers();
            if (enrichers != null) for (var entry : enrichers)
                if (entry instanceof org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher users)
                    users.setRangerUserStore(userStore);
        }
        if (snapshot.getServiceConfig() != null) context.getAuthContext().onServiceConfigsUpdate(snapshot.getServiceConfig());
        return engine;
    }

    static JsonObject javaDecision(RangerPolicyEngine engine, TagParity tagEnricher, JsonObject request) {
        RangerAccessRequest nativeRequest = TestPolicyEngine.gsonBuilder.fromJson(request, RangerAccessRequest.class);
        if (tagEnricher != null) tagEnricher.enrich(nativeRequest);
        int kind = request.has("policyType") ? request.get("policyType").getAsInt() : RangerPolicy.POLICY_TYPE_ACCESS;
        RangerAccessResult result = engine.evaluatePolicies(nativeRequest, kind, null);
        engine.evaluateAuditPolicies(result);
        JsonObject expected = new JsonObject();
        expected.addProperty("isAllowed", result.getIsAllowed());
        expected.addProperty("isAccessDetermined", result.getIsAccessDetermined());
        expected.addProperty("isAudited", result.getIsAudited());
        expected.addProperty("policyId", result.getPolicyId());
        expected.addProperty("policyVersion", result.getPolicyVersion());
        expected.addProperty("zoneName", result.getZoneName());
        if (result.getReason() != null) expected.addProperty("reason", result.getReason());
        if (kind != RangerPolicy.POLICY_TYPE_ACCESS || result.getAdditionalInfo() != null) {
            expected.add("additionalInfo", JSON.toJsonTree(result.getAdditionalInfo()));
        }
        return expected;
    }

    private static JsonObject scriptRefusal(JsonObject snapshot, JsonObject request) {
        // In this fixture each database has one script policy and all policy items target public.
        JsonElement database = request.getAsJsonObject("resource").getAsJsonObject("elements").get("database");
        for (JsonElement entry : snapshot.getAsJsonArray("policies")) {
            JsonObject policy = entry.getAsJsonObject();
            if (!policy.getAsJsonObject("resources").getAsJsonObject("database").getAsJsonArray("values").contains(database)) continue;
            JsonObject expected = new JsonObject();
            expected.addProperty("isAllowed", false);
            expected.addProperty("isAccessDetermined", true);
            expected.addProperty("isAudited", true);
            expected.add("policyId", policy.get("id"));
            expected.add("policyVersion", policy.get("version"));
            expected.addProperty("reason", "JavaScript execution is disabled");
            return expected;
        }
        throw new AssertionError("Missing script fixture for " + request);
    }
}
