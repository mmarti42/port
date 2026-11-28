import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerRequestExprResolver;
import org.apache.ranger.plugin.util.RangerUserStore;

/** Compares UTF-16 units in the actual resolver result, before UTF-8 serialization. */
public final class PrincipalTemplateOracle {
  public static void main(String[] args) throws Exception {
    JsonNode fixture = new ObjectMapper().readTree(Path.of(args[0]).toFile());
    int checked = 0;
    for (var sample : fixture.get("names")) {
      StringBuilder name = new StringBuilder();
      sample.forEach(unit -> name.append((char) unit.asInt()));
      var request = new RangerAccessRequestImpl();
      request.setUser(name.toString());
      request.setUserGroups(Set.of(name.toString()));
      request.setUserRoles(Set.of(name.toString()));
      request.setResource(new RangerAccessResourceImpl(Map.of("database", "test")));
      request.setAccessType("select");
      var users = new RangerUserStore();
      users.setUserAttrMapping(Map.of());
      users.setGroupAttrMapping(Map.of());
      RangerAccessRequestUtil.setRequestUserStoreInContext(request.getContext(), users);
      for (var expr : fixture.get("templates")) {
        var result = new RangerRequestExprResolver(expr.asText(), null).resolveExpressions(request);
        if (!name.toString().equals(result)) {
          throw new AssertionError(expr + " " + sample + " -> " + result.chars().boxed().toList());
        }
        checked++;
      }
    }
    System.out.println("SCRIPT_PRINCIPAL_TEMPLATES " + checked + " UTF-16 comparisons passed");
  }
}
