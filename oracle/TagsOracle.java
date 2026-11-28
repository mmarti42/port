package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.contextenricher.RangerTagEnricher;
import org.apache.ranger.plugin.contextenricher.RangerTagForEval;
import org.apache.ranger.plugin.model.RangerPolicy;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** Runs the actual Ranger tag enricher and both policy repositories on the same request. */
public final class TagsOracle {
    private static final String GP_SUITE = "greenplum_tags.json";
    private static final String APACHE_SUITE = "contextenricher/test_tagenricher_hive.json";
    private static final Gson json = new GsonBuilder().serializeNulls().setPrettyPrinting().create();

    private static JsonObject fixture(String name) throws IOException {
        return json.fromJson(Files.readString(Path.of("/fixtures", name)), JsonObject.class);
    }

    private static RangerTagEnricher enricher(ServiceTags tags, RangerServiceDef def) {
        // Same setup as Apache TestTagEnricher, with local data supplied directly.
        RangerTagEnricher ret = new RangerTagEnricher();
        ret.setServiceName(tags.getServiceName());
        ret.setServiceDef(def);
        ret.init();
        ret.setServiceTags(tags);
        return ret;
    }

    private static List<RangerTagForEval> enrich(RangerTagEnricher enricher, RangerAccessRequest request, RangerServiceDef def) {
        ((RangerMutableResource) request.getResource()).setServiceDef(def);
        enricher.enrich(request);
        Set<RangerTagForEval> matches = RangerAccessRequestUtil.getRequestTagsFromContext(request.getContext());
        return matches == null ? Collections.emptyList() : new ArrayList<>(matches);
    }

    @Test
    public void greenplumTagPolicies() throws Exception {
        runServiceSuite(GP_SUITE);
    }

    @Test
    public void greenplumTagScripts() throws Exception {
        runServiceSuite("greenplum_tag_scripts.json");
    }

    @Test
    public void greenplumTransforms() throws Exception {
        runServiceSuite("greenplum_transforms.json");
    }

    @Test
    public void greenplumZones() throws Exception {
        runServiceSuite("zones/greenplum_zones.json");
    }

    @Test
    public void greenplumPathTags() throws Exception {
        runServiceSuite("greenplum_path_tags.json");
    }

    private static void runServiceSuite(String suite) throws Exception {
        runServiceSuite(suite,fixture(suite));
    }

    static void runServiceSuite(String suite, JsonObject fixture) throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        ServicePolicies policies = json.fromJson(fixture, ServicePolicies.class);
        RangerPluginConfig config = new RangerPluginConfig("greenplum", policies.getServiceName(), "greenplum", null, null, null);
        RangerRoles roles = fixture.has("roles") ? json.fromJson(fixture.get("roles"),RangerRoles.class) : new RangerRoles();
        RangerPolicyEngine engine = new RangerPolicyEngineImpl(policies, new RangerPluginContext(config), roles);
        ServiceTags emptyDoc = new ServiceTags();
        emptyDoc.setServiceName(policies.getServiceName());
        ServiceTags tagDoc = fixture.has("serviceTags") ? json.fromJson(fixture.get("serviceTags"), ServiceTags.class) : emptyDoc;
        RangerTagEnricher withTags = enricher(tagDoc, policies.getServiceDef());
        RangerTagEnricher noTags = enricher(emptyDoc, policies.getServiceDef());
        // Ranger takes a distinct enrichment path for empty resources and _any:
        // it includes expired and unassigned tags. Exercise it before the PDP.
        if (suite.equals(GP_SUITE)) {
            var any = new RangerAccessRequestImpl(new RangerAccessResourceImpl(), "_any", "fixture_reader", null, null);
            any.setAccessTime(Date.from(Instant.parse("2025-03-01T00:00:00Z")));
            var all = enrich(withTags, any, policies.getServiceDef());
            assertEquals(tagDoc.getTags().size(), all.size());
            assertTrue(all.stream().allMatch(t -> t.getMatchType() == org.apache.ranger.plugin.policyresourcematcher.RangerPolicyResourceMatcher.MatchType.DESCENDANT));
            assertTrue(all.stream().anyMatch(t -> t.getType().equals("UNASSIGNED")));
        }
        List<String> mismatches = new ArrayList<>();
        int caseIndex = 0;
        for (var element : fixture.getAsJsonArray("tests")) {
            JsonObject test = element.getAsJsonObject();
            String name = test.get("name").getAsString();
            RangerAccessRequest request = TestPolicyEngine.gsonBuilder.fromJson(test.get("request"), RangerAccessRequest.class);
            boolean empty = test.has("emptyServiceTags") && test.get("emptyServiceTags").getAsBoolean();
            var matches = enrich(empty ? noTags : withTags, request, policies.getServiceDef());
            if (test.has("expectedTags")) {
                List<String> expected = new ArrayList<>();
                test.getAsJsonArray("expectedTags").forEach(tag -> expected.add(tag.getAsString()));
                assertEquals(name + " enriched tags", expected.stream().sorted().toList(), matches.stream().map(RangerTagForEval::getType).sorted().toList());
            }
            for (var mode : Map.of("result", RangerPolicy.POLICY_TYPE_ACCESS, "dataMaskResult",
                    RangerPolicy.POLICY_TYPE_DATAMASK, "rowFilterResult", RangerPolicy.POLICY_TYPE_ROWFILTER).entrySet()) {
                if (!test.has(mode.getKey())) continue;
                RangerAccessResult result = engine.evaluatePolicies(request, mode.getValue(), null);
                engine.evaluateAuditPolicies(result);
                JsonObject actual = new JsonObject();
                actual.addProperty("isAllowed", result.getIsAllowed());
                actual.addProperty("isAccessDetermined", result.getIsAccessDetermined());
                actual.addProperty("isAudited", result.getIsAudited());
                actual.addProperty("policyId", result.getPolicyId());
                actual.addProperty("policyVersion", result.getPolicyVersion());
                actual.add("additionalInfo", json.toJsonTree(result.getAdditionalInfo()));
                for (var field : test.getAsJsonObject(mode.getKey()).entrySet()) {
                    if (!field.getValue().equals(actual.get(field.getKey()))) {
                        mismatches.add(name + " / " + mode.getKey() + "." + field.getKey()
                            + " expected " + field.getValue() + ", Java returned " + actual.get(field.getKey()));
                    }
                }
                Oracle.capture(suite, name, caseIndex, result);
            }
            caseIndex++;
        }
        assertTrue(String.join("\n", mismatches), mismatches.isEmpty());
    }

    record Tag(String type, Map<String, String> attributes, String matchType) {}
    record TagRow(String name, List<Tag> tags) {}

    @Test
    public void observeApacheTagMatches() throws Exception {
        JsonObject fixture = fixture(APACHE_SUITE);
        ServiceTags tags = json.fromJson(fixture, ServiceTags.class);
        RangerServiceDef def = json.fromJson(fixture.get("serviceDef"), RangerServiceDef.class);
        RangerTagEnricher enricher = enricher(tags, def);
        List<TagRow> rows = new ArrayList<>();
        for (var element : fixture.getAsJsonArray("tests")) {
            JsonObject test = element.getAsJsonObject();
            var resource = json.fromJson(test.get("resource"), RangerAccessResourceImpl.class);
            var request = new RangerAccessRequestImpl(resource, test.get("accessType").getAsString(), "testUser", null, null);
            var matches = enrich(enricher, request, def);
            rows.add(new TagRow(test.get("name").getAsString(), matches.stream()
                .map(tag -> new Tag(tag.getType(), tag.getAttributes(), tag.getMatchType().name())).toList()));
        }
        Files.createDirectories(Path.of("/results"));
        Files.writeString(Path.of("/results/java-tags.json"), json.toJson(rows));
    }
}
