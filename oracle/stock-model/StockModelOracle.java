import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.TreeSet;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.model.RangerServiceDef.RangerAccessTypeDef;
import org.apache.ranger.plugin.model.validation.RangerServiceDefHelper;
import org.apache.ranger.plugin.util.ServiceDefUtil;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;

/** Projections of the same release operations used by the original JUnit classes. */
public final class StockModelOracle {
  private static final Gson JSON =
      new GsonBuilder().setDateFormat("yyyyMMdd-HH:mm:ss.SSSZ").setPrettyPrinting().create();

  public static void main(String[] args) throws Exception {
    Path fixtures = Path.of(args[0]);
    Path project = Path.of(args[1]);
    var observed = new JsonObject();
    var templates = new JsonObject();
    for (String name : List.of("hive", "s3")) {
      RangerServiceDef def =
          JSON.fromJson(
              Files.readString(
                  fixtures.resolve("admin/service-defs/test-" + name + "-servicedef.json")),
              RangerServiceDef.class);
      var helper = new RangerServiceDefHelper(def);
      var result = new JsonObject();
      for (var resource : def.getResources()) {
        result.addProperty(resource.getName(), helper.getRrnTemplate(resource.getName()));
      }
      templates.add(name, result);
    }
    observed.add("templates", templates);
    var input =
        JSON.fromJson(
            Files.readString(project.resolve("test_servicedef-normalize.json")),
            ServicePolicies.class);
    var def = input.getTagPolicies().getServiceDef();
    ServiceDefUtil.normalizeAccessTypeDefs(def, input.getServiceDef().getName());
    var columns = new JsonObject();
    columns.add("access", types(def.getAccessTypes()));
    columns.add("marker", types(def.getMarkerAccessTypes()));
    columns.add("mask", types(def.getDataMaskDef().getAccessTypes()));
    columns.add("filter", types(def.getRowFilterDef().getAccessTypes()));
    observed.add("normalized", columns);

    var tags =
        JSON.fromJson(Files.readString(project.resolve("tag-assignments.json")), ServiceTags.class);
    var flat = new JsonObject();
    int removed = tags.dedupTags();
    if (removed != 1 || tags.dedupTags() != 0)
      throw new AssertionError("unexpected tag dedup count");
    for (var assignment : tags.getResourceToTagIds().entrySet()) {
      var tagTypes = new TreeSet<String>();
      for (long id : assignment.getValue()) {
        var tag = tags.getTags().get(id);
        if (tag != null) tagTypes.add(tag.getType() + "/" + tag.getAttributes().get("level"));
      }
      flat.add(String.valueOf(assignment.getKey()), JSON.toJsonTree(tagTypes));
    }
    observed.add("tags", flat);
    Path reference = project.resolve("model-observations.json");
    if (!observed.equals(JsonParser.parseString(Files.readString(reference)))) {
      throw new AssertionError("stock model observation mismatch: " + observed);
    }
    System.out.printf(
        "STOCK_MODEL %d template tables, %d access sections, %d tag-assignment rows%n",
        templates.size(), columns.size(), flat.size());
  }

  private static JsonObject types(List<RangerAccessTypeDef> defs) {
    var result = new JsonObject();
    for (var d : defs) {
      result.add(
          d.getName(),
          JSON.toJsonTree(d.getImpliedGrants() == null ? List.of() : d.getImpliedGrants()));
    }
    return result;
  }
}
