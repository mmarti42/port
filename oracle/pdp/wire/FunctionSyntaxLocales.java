import com.google.gson.*;
import java.nio.file.*;
import java.util.Locale;
import org.apache.ranger.plugin.util.ScriptEngineUtil;

/** Measure Rhino's actual message and source line in one JVM locale per run. */
public final class FunctionSyntaxLocales {
  public static void main(String[] args) throws Exception {
    String lang = Locale.getDefault().getLanguage();
    var rows = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonArray();
    var engine = ScriptEngineUtil.createScriptEngine(null);
    for (var element : rows) {
      var row = element.getAsJsonObject();
      String src = "(function(){try{Function(" + row.get("body") + ");return 'null'}"
          + "catch(e){return JSON.stringify([e.name,typeof e.message,e.message,e.lineNumber])}})()";
      var observed = JsonParser.parseString((String) engine.eval(src)).getAsJsonArray();
      var expected = new JsonArray();
      expected.add("SyntaxError");
      expected.add("string");
      expected.add(row.get(lang));
      expected.add(row.get("line"));
      if (!expected.equals(observed))
        throw new AssertionError(lang + " " + row.get("body") + ": " + observed + " expected " + expected);
    }
    System.out.println("RHINO_FUNCTION_SYNTAX language=" + lang + " cases=" + rows.size());
  }
}
