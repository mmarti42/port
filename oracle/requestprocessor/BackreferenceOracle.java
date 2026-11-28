package org.apache.ranger.plugin.policyengine;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.google.gson.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.Test;
import org.slf4j.LoggerFactory;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;
import static org.junit.Assert.assertEquals;

/** Capture offsets, exceptions and Ranger's actual replacement result for the same text. */
public class BackreferenceOracle {
    private static final Gson gson=new GsonBuilder().disableHtmlEscaping().create();
    public static void main(String[] args) throws Exception {
        try(var out=new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))), StandardCharsets.UTF_8)){
            gson.toJson(observe(),out);
        }
    }
    @Test public void caseInsensitiveBackreferences()throws Exception {
        try(var in=new InputStreamReader(new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/requestprocessor/backreferences.json.gz"))),StandardCharsets.UTF_8)){
            assertEquals(gson.fromJson(in,JsonArray.class),observe());
        }
    }
    @Test public void greenplumMappedPrincipals()throws Exception {
        checkMappedPrincipals("backreference_access.json");
    }
    static void checkMappedPrincipals(String filename)throws Exception {
        var data=gson.fromJson(Files.readString(Path.of("/fixtures/requestprocessor",filename)),JsonObject.class);
        var policies=gson.fromJson(data,ServicePolicies.class);
        var props=new Properties();props.setProperty("ranger.plugin.greenplum.supports.name.transformation","true");
        var context=new RangerPluginContext(new RangerPluginConfig("greenplum",policies.getServiceName(),"backreference",props));
        var engine=new RangerPolicyEngineImpl(policies,context,new RangerRoles());
        context.getAuthContext().onServiceConfigsUpdate(policies.getServiceConfig());
        for(var item:data.getAsJsonArray("tests")){
            var test=item.getAsJsonObject();
            var resource=new RangerAccessResourceImpl(Map.of("database","orders"));
            resource.setServiceDef(policies.getServiceDef());
            var req=new RangerAccessRequestImpl(resource,"select",test.get("principal").getAsString(),Set.of(),Set.of());
            var actual=engine.evaluatePolicies(req,0,null);
            assertEquals(test.toString(),test.get("effective").getAsString(),req.getUser());
            assertEquals(test.toString(),test.get("policyId").getAsLong(),actual.getPolicyId());
            assertEquals(test.toString(),test.get("policyId").getAsLong()>=0,actual.getIsAllowed());
        }
    }
    private static JsonArray observe(){
        Logger logger=(Logger)LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        Level saved=logger.getLevel();logger.setLevel(Level.OFF);
        try {
            List<String> alphabet=List.of("A","a","S","s","ſ","K","k","K","Ι","ι","i","I","İ","ı","Σ","σ","ς","µ","Μ","ẞ","ß","É","é","𐐀","𐐨","😀");
            Set<String> inputs=new LinkedHashSet<>(List.of("","É","Éé","éaA","OKÉé","😀😀x","xXaA😀😀", "😀😀😀", "aßẞ","xXaA","KKK","KKK","𐐀𐐨𐐨","😀b😀baa","aAzz","ÉKÉk","áÁ"));
            for(String x:alphabet)for(String y:alphabet)inputs.add(x+y);
            Random random=new Random(290018);
            for(int i=0;i<200;i++){StringBuilder s=new StringBuilder();for(int n=3+random.nextInt(7);n>0;n--)s.append(alphabet.get(random.nextInt(alphabet.size())));inputs.add(s.toString());}
            var result=new JsonArray();
            for(String source:List.of("(?i)(.)\\1","(?iu)(.)\\1","(?i)(a)\\1|É","(?iu)(k)\\1","(?i)(?<x>.)\\k<x>","(?iu)(𐐀)\\1",
                "(?<n>.)(?i:\\k<n>)(?iu:\\k<n>)","(?<n>.)(?iu:\\k<n>)(?i:\\k<n>)","(.)(?iu:\\1)\\1",
                "(?iu)(.)(.)\\2\\1","(?iu)(.?)(\\1)\\2","(?iu)(.)(?:(?:\\1)z|\\1)","(?iu)(?=(.))\\1",
                "(?iu)(?:(.)a|b)\\1","(?iu)(?:([a-z])|(.))\\2","(?iu)(.{1,3})\\1", "(?i)(a)?\\1","(?iu)((.))\\1",
                "(?iu)(?:(.)(?=z)|([aé]))\\2","(?i)(a)\\1|OK","(?iu)(.)\\1|(.)\\2", "(?iu)(?:(.)\\1)++", "(?iu)(.)(?:\\1|x)\\1")) {
                var pattern=Pattern.compile(source);
                var replacement=new StringJoiner("/","<",">");
                for(int group=0;group<=pattern.matcher("").groupCount();group++) replacement.add("$"+group);
                if(source.contains("(?<n>")) replacement.add("${n}");
                var mapper=new RegEx();mapper.init("gp-principal",List.of("s~^agent-~~","s~"+source+"~"+replacement+"~","s~!~Z~"),"~");
                for(String input:inputs){
                    var test=new JsonObject();test.addProperty("pattern",source);test.addProperty("input",input);
                    test.addProperty("replacement",replacement.toString());
                    var offsets=new JsonArray();var match=pattern.matcher(input);
                    try {while(match.find()) {
                        offsets.add(match.start());offsets.add(match.end());
                        if(match.start()==match.end() && input.codePoints().anyMatch(Character::isSupplementaryCodePoint)) test.addProperty("emptySupplementary",true);
                    }}
                    catch (IndexOutOfBoundsException e){test.addProperty("findBounds",true);}
                    test.add("positions",offsets);
                    try{test.addProperty("whole",pattern.matcher(input).matches());}
                    catch (IndexOutOfBoundsException e){test.addProperty("wholeBounds",true);}
                    var mapped=new JsonArray();
                    mapper.transform("agent-"+input).chars().forEach(mapped::add);
                    test.add("mappedUTF16",mapped);
                    result.add(test);
                }
            }
            System.out.println("BACKREFERENCE_OBSERVATIONS "+result.size());
            return result;
        }finally{logger.setLevel(saved);}
    }
}
