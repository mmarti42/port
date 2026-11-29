import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import com.sun.net.httpserver.HttpServer;
import org.apache.ranger.authz.embedded.RangerEmbeddedAuthorizer;
import org.apache.ranger.plugin.contextenricher.*;
import org.apache.ranger.plugin.service.RangerBasePlugin;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.file.*;
import java.util.*;

/** Test-only reflection obtains the original refresher. No host API is exposed
 * to policy scripts. Every update still uses the real HTTP retriever and setter. */
public final class EmailLifecycle {
    static final ObjectMapper JSON=new ObjectMapper();
    static JsonNode stages;
    static volatile int current;
    static List<String> calls=new ArrayList<>();

    public static void main(String[] args)throws Exception{
        Path fixtures=Path.of(args[0]),out=Path.of(args[1]);
        boolean mapped=Boolean.parseBoolean(args[2]);
        Files.createDirectories(out);
        ObjectNode suite=(ObjectNode)JSON.readTree(fixtures.resolve("lifecycle.json").toFile());
        stages=suite.get("stages");current=0;
        ObjectNode policies=(ObjectNode)JSON.readTree(fixtures.resolve("policies.json").toFile());
        var e=policies.withObject("/serviceDef").putArray("contextEnrichers").addObject();
        e.put("name","users").put("enricher","org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher").putObject("enricherOptions").put("userStoreRetrieverClassName","org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever");
        if(mapped){
            suite.put("nameTransformation",true);
            var config=policies.putObject("serviceConfig");
            config.put("ranger.plugins.conf.mapping.username.handler","org.apache.ranger.ugsyncutil.transform.RegEx");
            config.put("ranger.plugins.conf.mapping.username.regex","s~^(.+)$~$1~");
            config.put("ranger.plugins.conf.mapping.regex.separator","~");
        }
        byte[] policyBytes=JSON.writeValueAsBytes(policies);
        var source=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        source.createContext("/",exchange->{
            try(exchange){
                String path=exchange.getRequestURI().getPath(),query=exchange.getRequestURI().getRawQuery();
                calls.add(current+" "+path+"?"+query);
                byte[] body;
                if(path.contains("policies/download")) body=policyBytes;
                else if(path.contains("roles/download"))body="{\"roleVersion\":4,\"rangerRoles\":[]}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                else if(path.contains("/xusers/")){
                    var stage=stages.get(current);int status=stage.path("status").asInt();
                    if(status!=200){exchange.sendResponseHeaders(status,-1);return;}
                    body=stage.path("document").asText().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                }else{exchange.sendResponseHeaders(304,-1);return;}
                exchange.getResponseHeaders().set("Content-Type","application/json");
                exchange.sendResponseHeaders(200,body.length);exchange.getResponseBody().write(body);
            }
        });
        source.start();
        try{
            suite.put("convertEmailToUsername",true);
            var props=suite.putObject("properties");
            props.put("ranger.authz.default.policy.source.impl","org.apache.ranger.admin.client.RangerAdminRESTClient");
            props.put("ranger.authz.default.policy.rest.url","http://127.0.0.1:"+source.getAddress().getPort());
            Path work=Files.createTempDirectory("email-lifecycle-");
            JSON.writeValue(work.resolve("policies.json").toFile(),policies);
            JSON.writeValue(work.resolve("http.json").toFile(),suite);
            String[] paths = {work.resolve("http.json").toString(), work.resolve("policies.json").toString(), out.resolve("java.json").toString()};
            EmailSourceHttpOracle.run(paths, (authorizer, test) -> advance(authorizer, test.get("stage").getAsInt()));
            JSON.writerWithDefaultPrettyPrinter().writeValue(out.resolve("calls.json").toFile(),calls);
        }finally{source.stop(0);}
    }

    static void advance(RangerEmbeddedAuthorizer authorizer,int stage)throws Exception{
        if(stage==current)return;
        if(stage!=current+1)throw new AssertionError("nonsequential stage");
        current=stage;
        Field plugins=RangerEmbeddedAuthorizer.class.getDeclaredField("plugins");plugins.setAccessible(true);
        Object authzPlugin=((Map<?,?>)plugins.get(authorizer)).get("gpdb_dev");
        var method=authzPlugin.getClass().getDeclaredMethod("getPlugin");method.setAccessible(true);
        RangerBasePlugin plugin=(RangerBasePlugin)method.invoke(authzPlugin);
        RangerUserStoreEnricher enricher=plugin.getUserStoreEnricher();
        Field field=RangerUserStoreEnricher.class.getDeclaredField("userStoreRefresher");field.setAccessible(true);
        ((RangerUserStoreRefresher)field.get(enricher)).populateUserStoreInfo();
        long expected=stage==4?10:stage==7?12:JSON.readTree(stages.get(stage).path("document").asText()).path("userStoreVersion").asLong();
        if(enricher.getUserStoreVersion()!=expected)throw new AssertionError("UserStore version did not update to "+expected);
    }
}
