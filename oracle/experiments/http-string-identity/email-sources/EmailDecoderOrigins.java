import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import com.google.gson.Gson;
import org.apache.ranger.plugin.util.*;
import org.apache.ranger.authorization.utils.JsonUtils;
import java.io.StringReader;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/** Actual decoder/key/value references. No JVM interface is exposed to scripts. */
public final class EmailDecoderOrigins {
    static final ObjectMapper JSON=new ObjectMapper();

    public static void main(String[] args) throws Exception {
        Path output=Path.of(args[0]);
        List<Object> rows=new ArrayList<>();
        String action=JSON.readValue("true".getBytes(java.nio.charset.StandardCharsets.UTF_8),String.class);
        for(String reader:List.of("embedded-gson","admin-JsonUtilsV2","cache-JsonUtils-Reader")) {
            for(boolean prior:List.of(false,true)) for(boolean dedup:List.of(false,true)) {
                String source="{\"userStoreVersion\":7,\"userAttrMapping\":{"+
                    (prior?"\"prefix\":{\"some\":\"true\"},":"")+
                    "\"true\":{\"_emailAddress\":\"alias@example.test\"}}}";
                RangerUserStore store=switch(reader) {
                    case "embedded-gson" -> new Gson().fromJson(source,RangerUserStore.class);
                    case "admin-JsonUtilsV2" -> JsonUtilsV2.jsonToObj(source,RangerUserStore.class);
                    default -> JsonUtils.jsonToObject(new StringReader(source),RangerUserStore.class);
                };
                rows.add(observe(reader+" prior="+prior+" dedup="+dedup,store,dedup,action));
            }
        }
        for(String id:List.of("embedded-deduptrue-priorfalse-restoretrue","embedded-deduptrue-priortrue-restoretrue","admin-deduptrue-priortrue-restoretrue","multi-url-deduptrue-priorfalse-restoretrue")) {
            try(var files=Files.list(output.resolve(id))) {
                Path file=files.filter(p->p.getFileName().toString().startsWith("seeded-")).findFirst().orElseThrow();
                try(var input=Files.newBufferedReader(file)) {
                    rows.add(observe("actual-persisted:"+id,JsonUtils.jsonToObject(input,RangerUserStore.class),true,action));
                }
            }
        }
        Map<String,Object> receipt=new TreeMap<>();
        receipt.put("java",System.getProperty("java.runtime.version"));
        receipt.put("observations",rows);
        Map<String,Object> libraries=new TreeMap<>();
        for(Class<?> type:List.of(ObjectMapper.class,com.fasterxml.jackson.core.JsonParser.class,RangerUserStore.class)) {
            Path jar=Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
            libraries.put(type.getName(),HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(jar))));
        }
        receipt.put("libraries",libraries);
        byte[] canonical=JSON.writeValueAsBytes(EmailSourceProfiles.sorted(receipt));
        String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonical));
        JSON.writerWithDefaultPrettyPrinter().writeValue(output.resolve("decoder-origins.json").toFile(),receipt);
        if(args.length>1) {
            String expected=JSON.readTree(Path.of(args[1]).toFile()).path("decoderDigest").asText();
            if(!expected.equals(digest)) throw new AssertionError("decoder digest "+digest+" expected "+expected);
        }
        System.out.println("EMAIL_DECODER_ORIGINS "+rows.size()+" "+digest);
    }

    static Object observe(String id,RangerUserStore store,boolean dedup,String action) {
        Map<String,Object> row=new TreeMap<>();
        var attrs=store.getUserAttrMapping();
        String before=attrs.keySet().stream().filter("true"::equals).findFirst().orElseThrow();
        String value=attrs.containsKey("prefix")?attrs.get("prefix").get("some"):null;
        row.put("id",id);
        row.put("orderBeforeDedup",List.copyOf(attrs.keySet()));
        row.put("keyCanonicalBeforeDedup",before==action);
        row.put("priorAttributeCanonical",value==action);
        if(dedup) store.dedupStrings();
        String user=new RangerUserStoreUtil(store).getUserNameFromEmail("alias@example.test");
        row.put("lookupText",user);
        row.put("lookupEqualsAction",user.equals(action));
        row.put("lookupSameAsAction",user==action);
        row.put("lookupSameAsPriorAttribute",value!=null && user==value);
        row.put("orderAfterDedup",List.copyOf(store.getUserAttrMapping().keySet()));
        return row;
    }
}
