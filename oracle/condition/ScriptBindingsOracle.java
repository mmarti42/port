package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import org.apache.ranger.plugin.util.ScriptEngineUtil;
import org.junit.Test;

import static org.junit.Assert.assertEquals;

public class ScriptBindingsOracle {
    @Test
    public void scriptResultsAcrossBindings() throws Exception {
        var cases = new ObjectMapper().readTree(Path.of("/fixtures/requestscripts/jsr223-bindings.json").toFile());
        var engine = ScriptEngineUtil.createScriptEngine(null);
        int results = 0;
        for (var row : cases) {
            var req = new RangerAccessRequestImpl(
                    new RangerAccessResourceImpl(Map.of("database", "db")), "select",
                    row.get("user").asText(), Set.of("staff"), Set.of());
            var evaluator = new RangerRequestScriptEvaluator(req, engine, false);
            var inputs = row.get("scripts");
            var expected = row.get("results");
            assertEquals(row.get("name").asText(), inputs.size(), expected.size());
            for (int i = 0; i < inputs.size(); i++) {
                String source = inputs.get(i).asText();
                assertEquals(row.get("name").asText() + ": " + source, expected.get(i).asText(),
                        String.valueOf(evaluator.evaluateScript(source)));
                results++;
            }
        }
        System.out.printf("JSR-223: %d script results in %d independent request contexts%n", results, cases.size());
    }
}
