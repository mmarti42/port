import com.google.gson.*;
import com.fasterxml.jackson.core.util.BufferRecycler;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicReferenceArray;
import org.apache.ranger.admin.client.RangerAdminRESTClient;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import org.apache.ranger.plugin.util.*;

/** Reads ordinary RangerRoles, including via the production Admin HTTP client and roles cache. */
public final class RoleOptionNumberLimits {
    static String packet(int version, String number) {
        return "{\"serviceName\":\"gpdb_dev\",\"roleVersion\":"+version+",\"rangerRoles\":[{\"name\":\"staff\",\"options\":{\"value\":"+number+"}}]}";
    }
    static String observation(String input, boolean embedded) throws Exception {
        try {
            RangerRoles doc = embedded ? new Gson().fromJson(input, RangerRoles.class) : JsonUtilsV2.jsonToObj(input, RangerRoles.class);
            Object v = doc.getRangerRoles().iterator().next().getOptions().get("value");
            return v.getClass().getSimpleName()+":"+v.hashCode();
        } catch (com.fasterxml.jackson.databind.JsonMappingException rejected) {
            return rejected.getClass().getSimpleName();
        }
    }
    static void published(String phase, RangerRolesProvider provider, RangerBasePlugin plugin, long version) {
        provider.loadUserGroupRoles(plugin);
        if (plugin.getRoles()==null || plugin.getRoles().getRoleVersion()!=version) throw new AssertionError(phase+" expected "+version);
        System.out.println("ROLE_NUMBER_PROVIDER "+phase+" "+version);
    }
    // Read-only observation of the pinned Jackson release's thread-local pool.
    static int retainedTokenCapacity() throws ReflectiveOperationException {
        var pool = JsonUtilsV2.getMapper().getFactory()._getBufferRecycler();
        var field = BufferRecycler.class.getDeclaredField("_charBuffers");
        field.setAccessible(true);
        var buffers = (AtomicReferenceArray<?>) field.get(pool);
        char[] token = (char[]) buffers.get(BufferRecycler.CHAR_TOKEN_BUFFER);
        return token == null ? 0 : token.length;
    }
    static void readDescription(RangerAdminRESTClient admin, AtomicReference<String> server, String document) throws Exception {
        server.set(document);
        var roles = admin.getRolesIfUpdated(-1, 0);
        var option = roles.getRangerRoles().iterator().next().getOptions().get("value");
        if (roles.getRoleVersion() != 7 || !Double.valueOf(2.5).equals(option)) {
            throw new AssertionError("incorrect role version or ordinary numeric option");
        }
    }
    static void checkBufferHistory(RangerAdminRESTClient admin, AtomicReference<String> data) throws Exception {
        String basic = packet(7, "2.5");
        String sameDocument = basic.replace("\"options\"", "\"description\":\"" + "описание🙂 ".repeat(5000) + "\",\"options\"");
        readDescription(admin, data, sameDocument);
        int before = retainedTokenCapacity();
        String metadata = basic.replace("\"options\"", "\"description\":\"" + "metadata ".repeat(1200) + "\",\"options\"");
        readDescription(admin, data, metadata);
        readDescription(admin, data, sameDocument);
        int after = retainedTokenCapacity();
        if (before <= 0 || after <= 0 || before == after) throw new AssertionError("unchanged Jackson token capacity");
        System.out.println("ROLE_TRANSPORT same document, version and numeric value; different retained parser capacity");
    }
    static void provider() throws Exception {
        String invalid=packet(8,"9".repeat(1001));
        var data=new AtomicReference<>(invalid);
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/",exchange->{
            try (exchange) {
                byte[] bytes=data.get().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type","application/json");
                exchange.sendResponseHeaders(200,bytes.length);
                exchange.getResponseBody().write(bytes);
            }
        });
        server.start();
        try {
            var cfg=new RangerPluginConfig("greenplum","gpdb_dev","greenplum",new Properties());
            String prefix=cfg.getPropertyPrefix();
            cfg.set(prefix+".policy.rest.url","http://127.0.0.1:"+server.getAddress().getPort());
            var admin=new RangerAdminRESTClient();
            admin.init("gpdb_dev","greenplum",prefix,cfg);
            try {
                admin.getRolesIfUpdated(-1,0);
                throw new AssertionError("Admin accepted the invalid role packet");
            } catch (com.fasterxml.jackson.databind.JsonMappingException expected) { }
            String cache=Files.createTempDirectory("role-number-cache").toString();
            var live=new RangerRolesProvider("greenplum","greenplum","gpdb_dev",admin,cache,cfg);
            var plugin=new RangerBasePlugin(cfg);
            published("cold-invalid",live,plugin,-1);
            data.set(packet(7,"999")); published("first-valid",live,plugin,7);
            data.set(invalid); published("warm-invalid",live,plugin,7);
            var restart=new RangerRolesProvider("greenplum","greenplum","gpdb_dev",admin,cache,cfg);
            plugin=new RangerBasePlugin(cfg);
            published("restart-invalid",restart,plugin,7);
            data.set(packet(9,"8")); published("after-recovery",restart,plugin,9);
            checkBufferHistory(admin, data);
        } finally {server.stop(0);}
    }
    public static void main(String[] args) throws Exception {
        JsonObject spec=JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
        var lengths=spec.getAsJsonArray("lengths");
        int count=0;
        for (var element:spec.getAsJsonArray("forms")) {
            var form=element.getAsJsonObject();
            String prefix=form.get("prefix").getAsString(),suffix=form.get("suffix").getAsString();
            for (int i=0;i<lengths.size();i++) {
                int length=lengths.get(i).getAsInt();
                String number=prefix+form.get("digit").getAsString().repeat(length-prefix.length()-suffix.length())+suffix;
                var expected=form.getAsJsonArray("expected").get(i).getAsJsonArray();
                for (int j=0;j<2;j++) {
                    String got=observation(packet(7,number),j==0);
                    if (!expected.get(j).getAsString().equals(got)) throw new AssertionError(form.get("name")+" "+length+" "+got);
                    count++;
                }
            }
        }
        if(count!=264) throw new AssertionError(count);
        System.out.println("ROLE_OPTION_NUMBERS "+count);
        provider();
    }
}
