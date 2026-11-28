import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import javax.script.ScriptException;
import org.mozilla.javascript.Context;
import org.mozilla.javascript.EcmaError;
import org.mozilla.javascript.EvaluatorException;
import org.mozilla.javascript.RhinoException;
import org.mozilla.javascript.engine.RhinoScriptEngineFactory;

/** Isolate the Rhino VM from JSR-223 using unchanged, host-independent policy sources. */
public class RhinoDeclarations {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static ObjectNode value(Object value) {
        ObjectNode result = JSON.createObjectNode().put("status", "value");
        if (!(value instanceof Boolean flag)) {
            throw new IllegalStateException("Expected a Boolean completion, got " + value);
        }
        return result.put("value", flag);
    }

    private static ObjectNode core(String source) {
        try (Context context = Context.enter()) {
            context.setLanguageVersion(Context.VERSION_ES6);
            return value(context.evaluateString(context.initStandardObjects(), source, "policy", 1, null));
        } catch (RhinoException failure) {
            String type = failure instanceof EcmaError error ? error.getName()
                    : failure instanceof EvaluatorException ? "SyntaxError" : failure.getClass().getSimpleName();
            return JSON.createObjectNode().put("status", "throw").put("error", type).put("message", failure.details());
        }
    }

    private static ObjectNode jsr223(String source) {
        try {
            return value(new RhinoScriptEngineFactory().getScriptEngine().eval(source));
        } catch (ScriptException failure) {
            return JSON.createObjectNode().put("status", "throw").put("message", failure.getMessage());
        }
    }

    private static void observe(Path dir, String suite, Set<String> names) throws Exception {
        var observed = new HashSet<String>();
        for (JsonNode row : JSON.readTree(dir.resolve(suite + ".json").toFile())) {
            String name = row.get("name").asText();
            if (!names.isEmpty() && !names.contains(name)) continue;
            String source = row.get("script").asText();
            // In eval-declarations these are the only references to host data or classes.
            if (source.contains("ctx.") || source.contains("Packages") || row.has("code")) {
                continue;
            }
            observed.add(name);
            ObjectNode observation = JSON.createObjectNode().put("suite", suite).put("name", name);
            observation.set("core", core(source));
            observation.set("jsr223", jsr223(source));
            System.out.println(JSON.writeValueAsString(observation));
        }
        if (!observed.containsAll(names)) throw new IllegalStateException("Missing control in " + suite);
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        observe(dir, "eval-declarations", Set.of());
        observe(dir, "direct-eval", Set.of("strict eval does not change outer binding"));
        observe(dir, "eval-arguments", Set.of("spread supplies the source"));
        observe(dir, "jsr223-policies", Set.of("top-level var compared with undefined"));
    }
}
