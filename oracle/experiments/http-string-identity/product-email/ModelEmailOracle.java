import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import com.google.gson.Gson;
import org.apache.ranger.authorization.utils.JsonUtils;
import org.apache.ranger.plugin.util.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Original readers, StringUtil dedup, email index and real cache codec. */
public final class ModelEmailOracle {
    static final ObjectMapper JSON=new ObjectMapper();
    static final String TRUE="\"true\":{\"_emailAddress\":\"alias@example.test\"}";
    static final String FALSE="\"false\":{\"_emailAddress\":\"false@example.test\"}";

    public static void main(String[] args) throws Exception {
        Map<String,String> variants=new LinkedHashMap<>();
        variants.put("basic",TRUE+","+FALSE);
        variants.put("prior-value","\"prefix\":{\"some\":\"true\"},"+TRUE+","+FALSE);
        variants.put("inner-value-first","\"prefix\":{\"some\":\"true\",\"true\":\"other\"},"+TRUE+","+FALSE);
        variants.put("inner-key-first","\"prefix\":{\"true\":\"other\",\"some\":\"true\"},"+TRUE+","+FALSE);
        variants.put("nulls","\"prefix\":{\"none\":null,\"some\":\"true\"},\"empty\":null,"+TRUE+","+FALSE);
        variants.put("unicode","\"😀é\":{\"BB\":\"true\",\"Aa\":\"other\",\"true\":\"other\"},"+TRUE+","+FALSE);
        variants.put("false-prior","\"prefix\":{\"some\":\"false\"},"+TRUE+","+FALSE);
        List<String> collisions=new ArrayList<>(List.of(""));
        for(int i=0;i<5;i++) {
            List<String> next=new ArrayList<>();
            for(String value:collisions) {next.add(value+"Aa");next.add(value+"BB");}
            collisions=next;
        }
        List<String> outer=new ArrayList<>(),inner=new ArrayList<>();
        for(String key:collisions) {outer.add("\""+key+"\":{\"some\":\"true\"}");inner.add("\""+key+"\":\"true\"");}
        variants.put("tree-outer",String.join(",",outer)+","+TRUE+","+FALSE);
        variants.put("tree-inner","\"prefix\":{"+String.join(",",inner)+",\"true\":\"other\"},"+TRUE+","+FALSE);
        ArrayNode cases=JSON.createArrayNode();
        for(var entry:variants.entrySet()) for(String reader:List.of("gson","jackson")) for(boolean dedup:List.of(false,true)) {
            String raw="{\"userStoreVersion\":7,\"userAttrMapping\":{"+entry.getValue()+"}}";
            RangerUserStore store=reader.equals("gson")?new Gson().fromJson(raw,RangerUserStore.class):JsonUtilsV2.jsonToObj(raw,RangerUserStore.class);
            if(dedup)store.dedupStrings();
            ObjectNode row=cases.addObject().put("name",entry.getKey()+"/"+reader+"/"+dedup).put("reader",reader).put("dedup",dedup).put("document",raw);
            row.set("expected",observe(store));
            StringWriter writer=new StringWriter();
            JsonUtils.objectToWriter(writer,store);
            ObjectNode cache=(ObjectNode)JSON.readTree(writer.toString());
            cache.remove("userStoreUpdateTime");
            row.put("cacheDocument",JSON.writeValueAsString(cache));
            ArrayNode restores=row.putArray("restores");
            for(boolean cacheDedup:List.of(false,true)) {
                RangerUserStore loaded=JsonUtils.jsonToObject(new StringReader(writer.toString()),RangerUserStore.class);
                if(cacheDedup)loaded.dedupStrings();
                ObjectNode restored=restores.addObject().put("dedup",cacheDedup);
                restored.set("expected",observe(loaded));
            }
        }
        ObjectNode result=JSON.createObjectNode().put("java",System.getProperty("java.runtime.version")).put("ranger","2.9.0");
        result.set("cases",cases);
        JSON.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[0]).toFile(),result);
        System.out.println("EMAIL_MODEL_ORIGINS "+cases.size()+" initial and "+cases.size()*2+" cache observations");
    }

    static ObjectNode observe(RangerUserStore store) throws Exception {
        ObjectNode row=JSON.createObjectNode();
        row.set("users",JSON.valueToTree(store.getUserAttrMapping().keySet()));
        ObjectNode attributes=row.putObject("attributes");
        store.getUserAttrMapping().forEach((user,attrs)->attributes.set(user,attrs==null?JSON.nullNode():JSON.valueToTree(attrs.keySet())));
        ObjectNode lookups=row.putObject("lookups");
        var util=new RangerUserStoreUtil(store);
        for(String email:List.of("alias@example.test","false@example.test")) {
            String name=util.getUserNameFromEmail(email);
            String a=JSON.readValue("true".getBytes(java.nio.charset.StandardCharsets.UTF_8),String.class);
            String b=JSON.readValue("false".getBytes(java.nio.charset.StandardCharsets.UTF_8),String.class);
            lookups.putObject(email).put("name",name).put("sameTrue",name==a).put("sameFalse",name==b);
        }
        return row;
    }
}
