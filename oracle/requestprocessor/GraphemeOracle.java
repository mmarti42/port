package org.apache.ranger.plugin.policyengine;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.google.gson.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;
import org.slf4j.LoggerFactory;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;
import static org.junit.Assert.assertEquals;

/** Unicode offsets come directly from Pattern; replacement strings come from Ranger RegEx. */
public class GraphemeOracle {
    private static final Gson gson=new GsonBuilder().disableHtmlEscaping().create();
    public static void main(String[] args) throws Exception {
        try (var out=new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))), StandardCharsets.UTF_8)){
            gson.toJson(observe(),out);
        }
    }
    @Test public void graphemeOffsetsAndReplacements() throws Exception {
        try (var in=new InputStreamReader(new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/requestprocessor/graphemes.json.gz"))), StandardCharsets.UTF_8)) {
            assertEquals(gson.fromJson(in,JsonObject.class), observe());
        }
    }
    private static JsonObject observe(){
        Logger logger=(Logger)LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        Level previous=logger.getLevel();logger.setLevel(Level.OFF);
        try {
            List<String> representatives = List.of("a","\r","\n","\u0001","\u0301","‍","🇦","\u0600","ः","ᄀ","ᅡ","ᆨ","가","각","👩");
            Set<String> basic=new LinkedHashSet<>(List.of("", "👩‍👩‍👧", "\u0600👩‍👧", "👩ः‍👧", "🇦🇧🇨🇩🇪", "áb́", "\r\n\n\r", " \u0301", "👋🏿", "\u0600\u0600각", "🇦🇧‍🇨"));
            for(String a:representatives)for(String b:representatives)for(String c:representatives)basic.add(a+b+c);
            Random random=new Random(290017);
            for(int i=0;i<1000;i++){StringBuilder s=new StringBuilder();for(int n=2+random.nextInt(10);n>0;n--)s.append(representatives.get(random.nextInt(representatives.size())));basic.add(s.toString());}
            List<String> focused=List.of("", "alice","áb́","a👩‍👧a", "\r\n","🇦🇧🇨🇩🇪", "\u0600👩‍👧","👩ः‍👧","👩\u0903‍‍👧","ᄀᄀ가ᅡᆨᆨ","ᄀ각ᆨ", "्̀́", "😀😀");
            JsonArray cases=new JsonArray();
            for(String p:List.of("\\X","\\b{g}")) add(cases,p,basic,false);
            for (String p:List.of("(\\X)", "\\X+", "\\X\\X", "(?i)\\X", "\\X\\p{M}", "a\\X", "(?=(\\X))\\1", "\\X(?=a)","(?:\\X|a)+", "(?:\\X)*a", ".\\X", "\\X??a", "(?<x>\\X)")) add(cases,p,focused,false);
            for (String p:List.of("áb\\b{g}\\p{M}", ".{3}\\b{g}\\p{M}", "(?<=\\X)a", "(?<!\\X)a")) add(cases,p,focused,true);
            JsonObject output=new JsonObject();output.addProperty("javaVersion",System.getProperty("java.runtime.version"));output.addProperty("seed",290017);output.add("cases",cases);
            System.out.println("GRAPHEME_OBSERVATIONS "+cases.size());
            return output;
        } finally {logger.setLevel(previous);}
    }
    private static void add(JsonArray cases,String source,Collection<String> inputs,boolean unsupported) {
        Pattern pattern=Pattern.compile(source);
        RegEx mapper=new RegEx();mapper.init("gp-user",List.of("s~"+source+"~<$0>~"),"~");
        for(String input:inputs) {
            JsonObject test=new JsonObject();test.addProperty("pattern",source);test.addProperty("input",input);
            JsonArray positions=new JsonArray();
            var matcher=pattern.matcher(input);
            boolean searchBoundary=false;
            int previous=0;
            while(matcher.find()){
                positions.add(matcher.start());positions.add(matcher.end());
                searchBoundary|=skipsSupplementary(input,previous,matcher.start());
                previous=matcher.end();
            }
            searchBoundary|=skipsSupplementary(input,previous,input.length());
            test.add("positions",positions);
            JsonArray units=new JsonArray();
            String result=mapper.transform(input);
            for(int i=0;i<result.length();i++)units.add((int)result.charAt(i));
            test.add("expectedUTF16",units);
            if(unsupported)test.addProperty("unsupported",true);
            else if(!source.equals("\\b{g}") && searchBoundary)test.addProperty("searchBoundary",true);
            cases.add(test);
        }
    }

    private static boolean skipsSupplementary(String input,int from,int to) {
        for(int i=from;i<to;i++)if(input.codePointAt(i)>Character.MAX_VALUE)return true;
        return false;
    }
}
