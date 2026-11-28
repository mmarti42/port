package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.ranger.plugin.contextenricher.RangerTagForEval;
import org.apache.ranger.plugin.model.RangerTag;
import org.apache.ranger.plugin.policyresourcematcher.RangerPolicyResourceMatcher.MatchType;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerRequestExprResolver;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.apache.ranger.plugin.util.ScriptEngineUtil;
import org.junit.Test;

import javax.script.ScriptEngine;
import java.nio.file.Path;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;

/** Replays the scalar assertions from RangerRequestScriptEvaluatorTest in the release JVM. */
public final class RequestScriptOracle {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    public void requestScriptValues() throws Exception {
        Path fixtures = Path.of("/fixtures/requestscripts");
        JsonNode data = mapper.readTree(fixtures.resolve("profiles.json").toFile());
        JsonNode cases = mapper.readTree(fixtures.resolve("cases.json").toFile());
        ScriptEngine engine = ScriptEngineUtil.createScriptEngine(null);
        Map<String, RangerRequestScriptEvaluator> evaluators = new HashMap<>();
        var profiles = data.path("profiles").fields();
        while (profiles.hasNext()) {
            var pair = profiles.next();
            JsonNode profile = pair.getValue();
            evaluators.put(pair.getKey(), new RangerRequestScriptEvaluator(request(data, profile),
                    engine, profile.path("json").asBoolean()));
        }
        assertEquals(279, cases.size());
        var assertions = (com.fasterxml.jackson.databind.node.ArrayNode) cases;
        assertions.addAll((com.fasterxml.jackson.databind.node.ArrayNode) mapper.readTree(fixtures.resolve("objects.json").toFile()));
        assertions.addAll((com.fasterxml.jackson.databind.node.ArrayNode) mapper.readTree(fixtures.resolve("programs.json").toFile()));
        for (JsonNode row : assertions) {
            String script = row.path("script").asText();
            Object value = evaluators.get(row.path("profile").asText()).evaluateScript(script);
            assertEquals(row.path("method").asText() + " " + script, row.get("expected"), mapper.valueToTree(value));
        }
        for (JsonNode row : mapper.readTree(fixtures.resolve("templates.json").toFile())) {
            String source = row.path("template").asText();
            var resolver = new RangerRequestExprResolver(source, null);
            var req = request(data, data.path("profiles").path(row.path("profile").asText()));
            assertEquals(source, row.path("expected").asText(), resolver.resolveExpressions(req));
        }
        JsonNode scores = mapper.readTree(fixtures.resolve("tag_scores.json").toFile());
        JsonNode absentMembers = mapper.readTree(fixtures.resolve("tag_absent_members.json").toFile());
        for (JsonNode row : scores.path("cases")) {
            var req = request(data, data.path("profiles").path("empty"));
            var attrs = mapper.convertValue(row.path("attributes"), new TypeReference<Map<String,String>>() {});
            var tag = new RangerTagForEval(new RangerTag("SCORE",attrs), MatchType.SELF);
            RangerAccessRequestUtil.setCurrentTagInContext(req.getContext(), tag);
            RangerAccessRequestUtil.setRequestTagsInContext(req.getContext(), Set.of(tag));
            var evaluator = new RangerRequestScriptEvaluator(req, engine, false);
            assertEquals(attrs.toString(), row.path("expected").asBoolean(), evaluator.evaluateConditionScript(scores.path("script").asText()));
            for (JsonNode expr : absentMembers) {
                assertEquals(expr.asText(), true, evaluator.evaluateConditionScript(expr.asText()));
            }
        }
    }

    @Test
    public void missingGroupAttributeMapping() throws Exception {
        var request = new RangerAccessRequestImpl();
        request.setUser("alice");
        request.setUserGroups(Set.of("analysts"));
        request.setUserRoles(Set.of());
        request.setResource(new RangerAccessResourceImpl(Map.of("database", "db")));
        request.setAccessType("select");
        var users = new RangerUserStore();
        users.setUserAttrMapping(Map.of("alice", Map.of("clearance", "approved")));
        RangerAccessRequestUtil.setRequestUserStoreInContext(request.getContext(), users);
        var engine = ScriptEngineUtil.createScriptEngine(null);
        var cases = mapper.readTree(Path.of("/fixtures/requestscripts/null_group_mapping.json").toFile());
        for (var row : cases) {
            var lazy = new RangerRequestScriptEvaluator(request, engine, false);
            assertEquals(row.toString(), row.path("expected").asBoolean(), lazy.evaluateConditionScript(row.path("script").asText()));
        }
        org.junit.Assert.assertThrows(NullPointerException.class, () -> new RangerRequestScriptEvaluator(request, engine, true));
    }

    private RangerAccessRequest request(JsonNode data, JsonNode profile) {
        var req = new RangerAccessRequestImpl();
        var fields = data.path("resource");
        var resource = new RangerAccessResourceImpl(mapper.convertValue(fields.path("elements"),
                new TypeReference<Map<String, Object>>() {}), fields.path("ownerUser").asText());
        req.setResource(resource);
        req.setResourceMatchingScope(RangerAccessRequest.ResourceMatchingScope.SELF);
        req.setUser(profile.path("user").asText());
        req.setUserGroups(mapper.convertValue(profile.path("userGroups"), new TypeReference<Set<String>>() {}));
        req.setUserRoles(mapper.convertValue(profile.path("userRoles"), new TypeReference<Set<String>>() {}));
        req.setAction("query");
        req.setAccessType("select");
        req.setAccessTime(new Date(1767225600000L));
        RangerAccessRequestUtil.setCurrentResourceInContext(req.getContext(), resource);
        Set<RangerTagForEval> tags = new HashSet<>();
        for (JsonNode t : data.path("tagSets").path(profile.path("tagSet").asText())) {
            var tag = new RangerTag(t.path("type").asText(), mapper.convertValue(t.path("attributes"),
                    new TypeReference<Map<String,String>>() {}));
            var tagForEval = new RangerTagForEval(tag, MatchType.SELF);
            if (tags.isEmpty()) {
                RangerAccessRequestUtil.setCurrentTagInContext(req.getContext(), tagForEval);
            }
            tags.add(tagForEval);
        }
        RangerAccessRequestUtil.setRequestTagsInContext(req.getContext(), tags);
        var users = new RangerUserStore();
        var attrMap = new TypeReference<Map<String, Map<String, String>>>() {};
        users.setUserAttrMapping(mapper.convertValue(data.path("userStore").get("userAttrMapping"), attrMap));
        users.setGroupAttrMapping(mapper.convertValue(data.path("userStore").get("groupAttrMapping"), attrMap));
        RangerAccessRequestUtil.setRequestUserStoreInContext(req.getContext(), users);
        return req;
    }
}
