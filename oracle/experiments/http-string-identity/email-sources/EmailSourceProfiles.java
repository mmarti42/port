import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import com.sun.net.httpserver.HttpServer;
import org.apache.ranger.admin.client.EmbeddedResourcePolicySource;
import org.apache.ranger.plugin.util.RangerUserStore;
import java.nio.file.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Research only. Original source retrievers + registered Ranger HTTP resource. */
public final class EmailSourceProfiles {
    static volatile boolean unavailable;
    static Path propertiesFile;
    static final ObjectMapper JSON = new ObjectMapper();
    public static class CachedSource extends EmbeddedResourcePolicySource {
        @Override public RangerUserStore getUserStoreIfUpdated(long version, long activation) { return null; }
    }
    static void afterSeed() throws Exception {
        unavailable = true;
        if (propertiesFile != null) Files.delete(propertiesFile);
    }
    static void recordCache(String cacheDir, Path output) throws Exception {
        try(var files=Files.list(Path.of(cacheDir))) {
            for(Path file:files.toList()) if(file.getFileName().toString().endsWith("_userstore.json")) Files.copy(file,output.resolve("seeded-"+file.getFileName()),StandardCopyOption.REPLACE_EXISTING);
        }
    }
    public static void main(String[] args) throws Exception {
        Path data = Path.of(args[0]);
        Path output = Path.of(args[1]);
        String mode = args[2];
        boolean dedup = Boolean.parseBoolean(args[3]);
        boolean prior = Boolean.parseBoolean(args[4]);
        boolean restore = Boolean.parseBoolean(args[5]);
        Files.createDirectories(output);
        Path work = Files.createTempDirectory("email-source-probe-");
        ObjectNode users = JSON.createObjectNode();
        users.put("userStoreVersion", 7);
        ObjectNode attrs = users.putObject("userAttrMapping");
        if (prior) attrs.putObject("prefix").put("some", "true");
        attrs.putObject("true").put("_emailAddress", "alias@example.test");
        attrs.putObject("false").put("_emailAddress", "false@example.test");
        attrs.putObject("1").put("_emailAddress", "one@example.test");
        users.putObject("groupAttrMapping");
        users.putObject("userGroupMapping");
        JSON.writeValue(work.resolve("users.json").toFile(),users);
        ObjectNode policies = (ObjectNode)JSON.readTree(data.resolve("policies.json").toFile());
        ObjectNode fixture = JSON.createObjectNode();
        fixture.put("convertEmailToUsername",true);
        fixture.put("mode",mode);
        fixture.put("restoreFromCache",restore);
        fixture.put("userStoreFile","users.json");
        ObjectNode props = fixture.putObject("properties");
        props.put("ranger.authz.service.gpdb_dev.dedup.strings",Boolean.toString(dedup));
        ObjectNode enricher = policies.withObject("/serviceDef").putArray("contextEnrichers").addObject();
        enricher.put("name","users").put("enricher","org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher");
        ObjectNode options = enricher.putObject("enricherOptions");
        options.put("userStoreRetrieverClassName","org.apache.ranger.plugin.contextenricher.RangerAdminUserStoreRetriever");
        ObjectNode roleDoc=JSON.createObjectNode().put("roleVersion",4);
        roleDoc.putArray("rangerRoles").addObject().put("name","_emailAddress.alias@example.test").putArray("users").addObject().put("name","true");
        var calls=new ArrayList<String>();
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        String base="http://127.0.0.1:"+server.getAddress().getPort();
        if(mode.startsWith("multi-")) {
            options.put("userStoreRetrieverClassName","org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever");
            if(mode.equals("multi-file")) {
                propertiesFile=work.resolve("users.properties");
                Files.writeString(propertiesFile,"true=alias@example.test\nfalse=false@example.test\n1=one@example.test\n");
                options.put("retriever_01_api","attrName=_emailAddress,dataFile="+propertiesFile);
            } else if(mode.equals("multi-url")) {
                Path token=work.resolve("token.conf");
                String conf="{\"tokenUrl\":\""+base+"/token\",\"headers\":[],\"params\":[]}";
                Files.writeString(token,Base64.getEncoder().encodeToString(conf.getBytes(StandardCharsets.UTF_8)));
                options.put("retriever_01_api","attrName=unused,userStoreURL="+base+"/attributes,configFile="+token);
            } else if(mode.equals("multi-role")) {
                options.put("retriever_01_role","attrName=_emailAddress");
            } else throw new IllegalArgumentException(mode);
        }
        byte[] policiesBytes=JSON.writeValueAsBytes(policies);
        ObjectNode urlDoc=JSON.createObjectNode();
        ObjectNode body=urlDoc.putObject("body");
        if(prior) body.putObject("aaa").putArray("some").add("true");
        body.putObject("true").putArray("_emailAddress").add("alias@example.test");
        body.putObject("false").putArray("_emailAddress").add("false@example.test");
        body.putObject("1").putArray("_emailAddress").add("one@example.test");
        server.createContext("/",exchange->{
            try(exchange) {
                String path=exchange.getRequestURI().getPath();
                calls.add(path+" "+exchange.getRequestURI().getQuery());
                byte[] bytes;
                if(path.contains("/policies/download/")) bytes=policiesBytes;
                else if(path.contains("/roles/download/")) bytes=JSON.writeValueAsBytes(roleDoc);
                else if(path.contains("/xusers/")) {
                    if(unavailable) {exchange.sendResponseHeaders(304,-1);return;}
                    bytes=JSON.writeValueAsBytes(users);
                } else if(path.equals("/token")) {
                    bytes="{\"access_token\":\"local-probe\"}".getBytes(StandardCharsets.UTF_8);
                } else if(path.equals("/attributes")) {
                    if(unavailable) {exchange.sendResponseHeaders(503,-1);return;}
                    bytes=JSON.writeValueAsBytes(urlDoc);
                } else {exchange.sendResponseHeaders(304,-1);return;}
                exchange.getResponseHeaders().set("Content-Type","application/json");
                exchange.sendResponseHeaders(200,bytes.length);
                exchange.getResponseBody().write(bytes);
            }
        });
        if(!mode.equals("embedded")) props.put("ranger.authz.default.policy.rest.url",base);
        if(mode.equals("admin") || mode.equals("multi-role")) props.put("ranger.authz.default.policy.source.impl","org.apache.ranger.admin.client.RangerAdminRESTClient");
        ArrayNode cases=fixture.putArray("cases");
        for(String[] pair:List.of(new String[]{"alias@example.test","true"},new String[]{"false@example.test","false"},new String[]{"one@example.test","1"},new String[]{"unknown@example.test","\"unknown\""})) {
            for(String action:pair[1].startsWith("\"")?List.of(pair[1]):List.of(pair[1],"\""+pair[1]+"\"")) {
                for(String kind:List.of("identity","equals","value")) {
                    String request="{\"user\":{\"name\":\""+pair[0]+"\"},\"access\":{\"action\":"+action+",\"permissions\":[\"select\"],\"resource\":{\"name\":\"database:"+kind+"\"}},\"context\":{\"serviceName\":\"gpdb_dev\"}}";
                    cases.addObject().put("name",pair[0]+"/"+action+"/"+kind).put("path","/authz/v1/authorize").put("caller","delegate").put("body",request).putObject("expected");
                }
            }
        }
        JSON.writeValue(work.resolve("policies.json").toFile(),policies);
        JSON.writeValue(work.resolve("http.json").toFile(),fixture);
        server.start();
        try {
            EmailSourceHttpOracle.main(new String[]{work.resolve("http.json").toString(),work.resolve("policies.json").toString(),output.resolve("java.json").toString()});
            JSON.writeValue(output.resolve("calls.json").toFile(),calls);
            JSON.writeValue(output.resolve("fixture.json").toFile(),fixture);
            if (args.length > 6) {
                var expected=JSON.readTree(Path.of(args[6]).toFile()).path("profiles").path(output.getFileName().toString());
                String digest=digest(JSON.readValue(output.resolve("java.json").toFile(),List.class));
                if(expected.path("cases").asInt()!=21 || !expected.path("digest").asText().equals(digest))
                    throw new AssertionError(output.getFileName()+" observed "+digest+" expected "+expected);
                System.out.println("EMAIL_SOURCE_VERIFIED "+output.getFileName()+" 21 full responses "+digest);
            }
        } finally {server.stop(0);}
    }

    static String digest(List<?> observations) throws Exception {
        List<Object> canonical=new ArrayList<>();
        for(Object entry:observations) {
            Map<?,?> row=(Map<?,?>)entry;
            canonical.add(sorted(Map.of("name",row.get("name"),"status",row.get("status"),"json",row.get("json"))));
        }
        return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(JSON.writeValueAsBytes(canonical)));
    }

    static Object sorted(Object value) {
        if(value instanceof Map<?,?> map) {
            var result=new TreeMap<String,Object>();
            map.forEach((k,v)->result.put(k.toString(),sorted(v)));
            return result;
        }
        if(value instanceof List<?> list) return list.stream().map(EmailSourceProfiles::sorted).toList();
        return value;
    }
}
