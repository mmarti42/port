package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import java.io.OutputStreamWriter;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.zip.GZIPOutputStream;

/** Regenerates data, not executable JDK code. Requires the pinned oracle JDK17. */
public final class UnicodeDataGenerator {
    public static void main(String[] args) throws Throwable {
        Class<?> predicates=Class.forName("java.util.regex.CharPredicates");
        Class<?> predicate=Class.forName("java.util.regex.Pattern$CharPredicate");
        Method test=predicate.getDeclaredMethod("is",int.class);test.setAccessible(true);
        Map<String,Object> out=new LinkedHashMap<>();
        out.put("javaVersion",System.getProperty("java.runtime.version"));
        Map<String,List<Integer>> sets=new TreeMap<>();
        String property="Cn Lu Ll Lt Lm Lo Mn Me Mc Nd Nl No Zs Zl Zp Cc Cf Co Cs Pd Ps Pe Pc Po Sm Sc Sk So Pi Pf L M N Z C P S LC LD L1 all ASCII Alnum Alpha Blank Cntrl Digit Graph Lower Print Punct Space Upper XDigit javaLowerCase javaUpperCase javaAlphabetic javaIdeographic javaTitleCase javaDigit javaDefined javaLetter javaLetterOrDigit javaJavaIdentifierStart javaJavaIdentifierPart javaUnicodeIdentifierStart javaUnicodeIdentifierPart javaIdentifierIgnorable javaSpaceChar javaWhitespace javaISOControl javaMirrored";
        String unicode="ALPHABETIC ASSIGNED CONTROL DIGIT HEXDIGIT IDEOGRAPHIC JOINCONTROL LETTER LOWERCASE NONCHARACTERCODEPOINT TITLECASE PUNCTUATION UPPERCASE WHITESPACE WORD ALNUM ALPHA BLANK CNTRL GRAPH LOWER PRINT PUNCT SPACE UPPER XDIGIT";
        for(String methodName:List.of("forProperty","forUnicodeProperty")) {
            Method factory=predicates.getDeclaredMethod(methodName,String.class,boolean.class);factory.setAccessible(true);
            for(String name:(methodName.equals("forProperty")?property:unicode).split(" ")) for(boolean insensitive:List.of(false,true)) {
                Object p=factory.invoke(null,name,insensitive);if(p==null)continue;
                MethodHandle handle=MethodHandles.lookup().unreflect(test).bindTo(p).asType(MethodType.methodType(boolean.class,int.class));
                List<Integer> ranges=new ArrayList<>();int start=-1;
                for(int cp=0;cp<=0x110000;cp++) {
                    boolean member=cp<0x110000 && (boolean)handle.invokeExact(cp);
                    if(member && start<0)start=cp;
                    if(!member && start>=0){ranges.add(start);ranges.add(cp-1);start=-1;}
                }
                sets.put((methodName.equals("forProperty")?"p":"u")+(insensitive?"i:":":")+name,ranges);
            }
        }
        Map<String,List<Integer>> grouped=new TreeMap<>();
        Map<Integer,List<Integer>> folds=new TreeMap<>();
        List<int[]> caseMappings=new ArrayList<>();
        for(int cp=0;cp<=0x10ffff;cp++) {
            String script="sc:"+Character.UnicodeScript.of(cp).name();
            append(grouped.computeIfAbsent(script,k->new ArrayList<>()),cp);
            Character.UnicodeBlock block=Character.UnicodeBlock.of(cp);
            if(block!=null)append(grouped.computeIfAbsent("blk:"+block.toString(),k->new ArrayList<>()),cp);
            int upper=Character.toUpperCase(cp),fold=Character.toLowerCase(upper);
            if(upper!=cp || fold!=cp)caseMappings.add(new int[]{cp,upper,fold});
            if(upper!=fold || fold!=cp)folds.computeIfAbsent(fold,k->new ArrayList<>()).add(cp);
        }
        sets.putAll(grouped);out.put("sets",sets);
        folds.forEach((fold,group)->{if(!group.contains(fold))group.add(fold);Collections.sort(group);});
        out.put("folds",folds.values().stream().filter(a->a.size()>1).toList());
        out.put("caseMappings",caseMappings);
        Map<String,String> aliases=new TreeMap<>();
        for(Class<?> type:List.of(Character.UnicodeBlock.class,Character.UnicodeScript.class)) {
            for(Field field:type.getDeclaredFields()) if(Map.class.isAssignableFrom(field.getType())) {
                field.setAccessible(true);Object value=field.get(null);if(!(value instanceof Map<?,?> map))continue;
                for(var entry:map.entrySet()) if(entry.getKey() instanceof String && (entry.getValue() instanceof Character.UnicodeBlock || entry.getValue() instanceof Character.UnicodeScript)) {
                    String prefix=type==Character.UnicodeBlock.class?"blk:":"sc:";
                    aliases.put(prefix+entry.getKey(),prefix+entry.getValue());
                }
            }
        }
        out.put("aliases",aliases);
        try(var writer=new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))),StandardCharsets.UTF_8)){new Gson().toJson(out,writer);}
        System.out.println("UNICODE17_DATA "+sets.size()+" property sets, "+aliases.size()+" aliases, "+folds.size()+" fold keys");
    }
    private static void append(List<Integer> ranges,int cp){int n=ranges.size();if(n>0 && ranges.get(n-1)==cp-1)ranges.set(n-1,cp);else {ranges.add(cp);ranges.add(cp);}}
}
