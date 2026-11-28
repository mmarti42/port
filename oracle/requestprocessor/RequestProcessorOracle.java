package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.service.RangerDefaultRequestProcessor;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** Differential fixtures execute unmodified Ranger 2.9.0 processor and RegEx. */
public final class RequestProcessorOracle {
    private static final Gson JSON = new GsonBuilder().serializeNulls().create();
    private static final String PREFIX = "ranger.plugin.greenplum";
    private static final String POLICY = "{\"serviceName\":\"gp\",\"policyVersion\":1,\"serviceDef\":{\"name\":\"greenplum\",\"resources\":[{\"itemId\":1,\"name\":\"database\",\"level\":10}],\"accessTypes\":[{\"itemId\":1,\"name\":\"select\"}]},\"policies\":[]}";

    @Test
    public void preprocessingAndRegex() throws Exception {
        TestPolicyEngine.setUpBeforeClass();
        JsonObject fixture = JSON.fromJson(Files.readString(Path.of("/fixtures/requestprocessor/preprocess.json")), JsonObject.class);
        int count = 0;
        for (JsonElement entry : fixture.getAsJsonArray("regexCases")) {
            JsonObject test = entry.getAsJsonObject();
            RegEx mapper = new RegEx();
            List<String> patterns = JSON.fromJson(test.get("patterns"), new TypeToken<List<String>>(){}.getType());
            mapper.init("ranger.plugins.conf.mapping.username.regex", patterns, test.has("separator") ? test.get("separator").getAsString() : null);
            assertEquals(test.get("name").getAsString(), test.get("expected").getAsString(), mapper.transform(test.get("input").getAsString()));
            count++;
        }
        for (JsonElement entry : fixture.getAsJsonArray("processorCases")) {
            JsonObject test = entry.getAsJsonObject();
            JsonObject options = test.has("options") ? test.getAsJsonObject("options") : new JsonObject();
            Properties properties = new Properties();
            set(properties, options, "NameTransformation", ".supports.name.transformation");
            set(properties, options, "ConvertEmailToUsername", ".convert.emailToUser");
            set(properties, options, "UseRangerGroups", ".use.rangerGroups");
            set(properties, options, "UseOnlyRangerGroups", ".use.only.rangerGroups");
            set(properties, options, "UseForwardedIPAddress", ".use.x-forwarded-for.ipaddress");
            set(properties, options, "ClusterName", ".access.cluster.name");
            set(properties, options, "ClusterType", ".access.cluster.type");
            if (options.has("TrustedProxyAddresses")) {
                List<String> proxies = JSON.fromJson(options.get("TrustedProxyAddresses"),new TypeToken<List<String>>(){}.getType());
                properties.setProperty(PREFIX+".trusted.proxy.ipaddresses",String.join(",",proxies));
            }
            RangerPluginContext context = new RangerPluginContext(new RangerPluginConfig("greenplum","gp","requestprocessor",properties));
            PolicyEngine engine = new PolicyEngine(JSON.fromJson(POLICY,ServicePolicies.class),context,new RangerRoles(),false);
            // RangerBasePlugin.setPolicies applies these after construction.
            engine.setUseForwardedIPAddress(context.getConfig().isUseForwardedIPAddress());
            engine.setTrustedProxyAddresses(context.getConfig().getTrustedProxyAddresses());
            if (test.has("serviceConfig")) {
                Map<String,String> serviceConfig = JSON.fromJson(test.get("serviceConfig"),new TypeToken<Map<String,String>>(){}.getType());
                context.getAuthContext().onServiceConfigsUpdate(serviceConfig);
            }
            if (test.has("userStore")) context.getAuthContext().setUserStore(JSON.fromJson(test.get("userStore"),RangerUserStore.class));
            RangerAccessRequest request = TestPolicyEngine.gsonBuilder.fromJson(test.get("request"),RangerAccessRequest.class);
            JsonObject expected = test.getAsJsonObject("expected");
            Throwable failure = null;
            try { new RangerDefaultRequestProcessor(engine).preProcess(request); } catch (Throwable error) { failure=error; }
            if (expected.has("error")) {
                assertTrue(test.get("name")+": Java should fail",failure!=null);
            } else {
                if (failure!=null) throw new AssertionError(test.get("name").getAsString(),failure);
                JsonObject actual = new JsonObject();
                actual.addProperty("user",request.getUser());
                List<String> groups = request.getUserGroups()==null ? null : new ArrayList<>(request.getUserGroups());
                if (groups!=null) Collections.sort(groups);
                actual.add("userGroups",JSON.toJsonTree(groups));
                actual.addProperty("clientIPAddress",request.getClientIPAddress());
                actual.addProperty("clusterName",request.getClusterName());
                actual.addProperty("clusterType",request.getClusterType());
                actual.add("tokenUser",JSON.toJsonTree(request.getContext().get("token:USER")));
                actual.add("tokenOwner",JSON.toJsonTree(request.getContext().get("token:OWNER")));
                actual.add("preprocessed",JSON.toJsonTree(request.getContext().get("ISREQUESTPREPROCESSED")));
                for (Map.Entry<String,JsonElement> field:expected.entrySet()) assertEquals(test.get("name")+": "+field.getKey(),field.getValue(),actual.get(field.getKey()));
            }
            count++;
        }
        System.out.println("REQUESTPROCESSOR_PARITY "+count+" fixtures passed");
    }

    private static void set(Properties properties,JsonObject options,String name,String suffix) {
        if (options.has(name)) properties.setProperty(PREFIX+suffix,options.get(name).getAsString());
    }
}
