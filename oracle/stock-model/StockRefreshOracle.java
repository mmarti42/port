import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doAnswer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.ranger.admin.client.RangerAdminClient;
import org.apache.ranger.plugin.policyengine.TestPolicyRefresher;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.PolicyRefresher;
import org.apache.ranger.plugin.util.ServicePolicies;

/** Observe the release refresher synchronously using the stock test's mocks. */
public final class StockRefreshOracle {
  private static Object field(TestPolicyRefresher stock, String name) throws Exception {
    Field f = TestPolicyRefresher.class.getDeclaredField(name);
    f.setAccessible(true);
    return f.get(stock);
  }

  public static void main(String[] args) throws Exception {
    JsonArray rows = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonArray();
    Path cache = Files.createTempDirectory("stock-refresh-");
    TestPolicyRefresher stock = null;
    AtomicLong installed = new AtomicLong(-1);
    try {
      Method load = PolicyRefresher.class.getDeclaredMethod("loadPolicy");
      load.setAccessible(true);
      for (JsonElement element : rows) {
        var row = element.getAsJsonObject();
        if (stock == null || row.get("restart").getAsBoolean()) {
          stock = new TestPolicyRefresher();
          Field dir = TestPolicyRefresher.class.getDeclaredField("tempFolder");
          dir.setAccessible(true);
          dir.set(stock, cache);
          stock.setUp();
          installed.set(-1);
          RangerBasePlugin plugin = (RangerBasePlugin) field(stock, "mockPlugin");
          PolicyRefresher writer = (PolicyRefresher) field(stock, "policyRefresher");
          doAnswer(
                  inv -> {
                    ServicePolicies pol = inv.getArgument(0);
                    installed.set(pol == null ? -1 : pol.getPolicyVersion());
                    if (pol != null) writer.saveToCache(pol);
                    return null;
                  })
              .when(plugin)
              .setPolicies(nullable(ServicePolicies.class));
        }
        var rc = (PolicyRefresher) field(stock, "policyRefresher");
        var admin = (RangerAdminClient) field(stock, "mockRangerAdminClient");
        doAnswer(
                inv -> {
                  long known = inv.getArgument(0);
                  if (known != row.get("javaKnown").getAsLong())
                    throw new AssertionError("last known " + known);
                  int status = row.get("status").getAsInt();
                  if (status == 503) throw new IOException("fixture offline");
                  if (status == 304) return null;
                  var full = new ServicePolicies();
                  full.setServiceName("testService");
                  full.setServiceId(1L);
                  full.setPolicyVersion(row.get("version").getAsLong());
                  return full;
                })
            .when(admin)
            .getServicePoliciesIfUpdated(anyLong(), anyLong());
        load.invoke(rc);
        if (installed.get() != row.get("active").getAsLong())
          throw new AssertionError("refresh " + row + " produced " + installed);
      }
    } finally {
      if (stock != null) stock.tearDown();
    }
    System.out.println("STOCK_REFRESH " + rows.size() + " active-version observations");
  }
}
