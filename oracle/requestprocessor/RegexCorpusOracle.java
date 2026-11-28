package org.apache.ranger.plugin.policyengine;

import com.google.gson.*;
import org.apache.ranger.ugsyncutil.transform.RegEx;
import org.junit.Test;
import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.util.zip.*;
import java.util.regex.*;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import org.slf4j.LoggerFactory;
import static org.junit.Assert.assertEquals;

/** Deterministic adversarial/property corpus, evaluated by Ranger's own RegEx. */
public final class RegexCorpusOracle {
    private static final Gson JSON=new GsonBuilder().disableHtmlEscaping().create();
    private static final List<String> UNSUPPORTED=List.of("\\uD83D");
    public static void main(String[] args)throws Exception {
        Logger logger=(Logger)LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");Level previous=logger.getLevel();logger.setLevel(Level.OFF);
        try(var writer=new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))),java.nio.charset.StandardCharsets.UTF_8)){JSON.toJson(generate(),writer);}finally{logger.setLevel(previous);}
    }
    @Test public void generatedJavaPatternCorpus()throws Exception {
        Logger logger=(Logger)LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        Level previous=logger.getLevel();logger.setLevel(Level.OFF);
        try {
        JsonObject fixture;try(var reader=new InputStreamReader(new GZIPInputStream(Files.newInputStream(Path.of("/fixtures/requestprocessor/patterns_generated.json.gz"))),java.nio.charset.StandardCharsets.UTF_8)){fixture=JSON.fromJson(reader,JsonObject.class);}
        for(JsonElement element:fixture.getAsJsonArray("cases")) {
            JsonObject test=element.getAsJsonObject();String actual=transform(test.get("pattern").getAsString(),test.get("replacement").getAsString(),test.get("input").getAsString());
            assertEquals(test.get("pattern")+" "+test.get("input"),test.get("expectedUTF16"),units(actual));
        }
        // Java can address each UTF-16 code unit of a surrogate pair inside a
        // lookbehind. The normal UTF-8 identity wire format cannot encode an
        // isolated half. Keep this explicit boundary even for named escapes.
        var low = Pattern.compile("\\N{LOW SURROGATES DE00}");
        assertEquals(true, low.matcher("\uDE00").matches());
        assertEquals(false, low.matcher("😀").find());
        assertEquals(false, Pattern.compile("(?<!\\N{LOW SURROGATES DE00})\\z").matcher("😀").find());
        System.out.println("JAVA_PATTERN_CORPUS "+fixture.getAsJsonArray("cases").size()+" observations passed");
        } finally {logger.setLevel(previous);}
    }
    private static String transform(String pattern,String replacement,String input){RegEx mapper=new RegEx();mapper.init("name",List.of("s~"+pattern+"~"+replacement+"~"),"~");return mapper.transform(input);}
    private static JsonArray units(String value){JsonArray result=new JsonArray();for(int i=0;i<value.length();i++)result.add((int)value.charAt(i));return result;}
    private static JsonObject generate() {
        List<String> patterns=new ArrayList<>(List.of("a","a+","a++a","a*+a","(a|ab)++b","(a)?b","((a)?b)+","(a(b)?)+","(?<n>a)(b)?","(?<x>a)\\k<x>","(a)\\12","(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)\\12","(?i)(a)\\1","(?iu)(é)\\1","(?=a)","(?<=a)b","(?<!a)b","^","$","\\A","\\Z","\\z","\\b","\\B","\\b\\w+\\b","\\R","\\h+","\\v+","\\x{1f600}","\\uD83D\\uDE00","\\Qé.a #\\E+","(?x) a #comment\n b","(?x)[ a b ]+","(?x)[a\\ b]+","[a-z&&[^aeiou]]+","[a-z[A-Z]]+","[[a-c]&&[b-d]]+","[\\h&&[^ ]]+","[\\p{L}&&[^\\p{Lu}]]+","[^a]+","[a-]+","[-a]+","[]a]+","[a&&]+","\\p{javaLowerCase}+","\\p{IsAlphabetic}+","\\p{IsWhite_Space}+","\\p{InBasic_Latin}+","\\p{sc=Greek}+","\\p{script=Latn}+","\\p{blk=BasicLatin}+","\\p{gc=LC}+","(?i)\\p{Ll}+","(?U)\\p{Lower}+","(?i)\\p{javaUpperCase}+","(?U)\\b\\w+\\b","(?iu)ß","(?iu)ßa","(?iu)[ß]","(?iu)[ß-ß]","(?iu)[ı-ı]","(?iu)[ı]","(?iu)[a-z]+","(?i:é)|(?i:k)","(?i)a(?-i)b","(?U-u)\\w+","(?U-U)\\w+","\\j","(?#comment)a"));
        for(String flags:List.of("","i","u","iu","U","iU","m","d","dm","s","ds","x")) for(String base:List.of(".","^a$","[a-z]+","\\w+","\\d+","\\s+")) patterns.add(flags.isEmpty()?base:"(?"+flags+")"+base);
        patterns.addAll(List.of("[&&a]+","[a&&&&b]+","[a&&[b]c]+","[a[b]&&[bc]]+","[^a&&b]+","[a\\-z]+","[a-\\d]+","[\\d-a]+","[a&&[^a]]+","[\\Q-]#\\E]+","(?i)[^a-z]+","(?iu)[^a-z]+","(?iu)[µ-µ]+","(?iu)µa","(?iu)[å-å]+","(?iu)åa","(?U)\\p{lower}+","(?U)\\p{LOWER}+","(?iU-U)[a-z]+","(?x)[a #comment\n b]+","\\pL+","\\p{IsLatin}+","\\p{IsGreek}+","\\p{block=Emoticons}+","\\p{IsJoin_Control}+","\\p{javaJavaIdentifierStart}+","\\p{javaMirrored}+","\\p{Cs}+","\\p{C}+","(?i)\\p{javaTitleCase}+","(?iu)[k]+","(?iu)[k-k]+","\\07","\\077","\\0377","\\0400","\\cJ","\\x41","\\u0041","(?m)^a|b$","(?dm)^a|b$","(?s)a.(?-s)b.","(?x)\\Q a#b \\E+"));
        for(String property:List.of("javaLowerCase","javaUpperCase","javaTitleCase","javaAlphabetic","javaIdeographic","javaDigit","javaDefined","javaLetter","javaLetterOrDigit","javaJavaIdentifierStart","javaJavaIdentifierPart","javaUnicodeIdentifierStart","javaUnicodeIdentifierPart","javaIdentifierIgnorable","javaSpaceChar","javaWhitespace","javaISOControl","javaMirrored","Lu","Ll","Lt","Lm","Lo","Mn","Me","Mc","Nd","Nl","No","Zs","Zl","Zp","Cc","Cf","Co","Cs","Cn","Pd","Ps","Pe","Pc","Po","Sm","Sc","Sk","So","Pi","Pf","LC","LD","L1","all"))patterns.add("\\p{"+property+"}+");
        patterns.addAll(List.of("(?x)a{ 1 , 2 }","(?x)\\u 0041","(?x)\\x 41","(?<=(a{2}))b","(?<=(a))b","(?<=a+)b","(?i-m:ab)|(?m-i:^a$)"));
        patterns.addAll(List.of("\\N{LATIN CAPITAL LETTER A}","[\\N{LATIN CAPITAL LETTER A}]"));
        patterns.addAll(List.of("\\X","\\b{g}"));
        patterns.add("(?c)a");
        patterns.addAll(UNSUPPORTED);
        patterns.addAll(List.of("(?<=(a+))b","(?<=(aa|a))b","(a)(?<=\\1)b"));
        List<String> inputs=new ArrayList<>(List.of("","a","b","ab","aba","aab","abab","aaab","aa","aA","Aa","AA","banana","abcdefabcdef","é","É","éÉ","éé","ı","İ","i","I","k","K","K","ſ","s","ß","ẞ","ßa","ẞa","αΑ","πΠ","a\nb","a\rb","a\r\nb","a\u0085b","a\u2028b","a\u2029b","a\n","a\r\n","abc 123","１２３","\u00a0","\u2007","\u200c","\u0301","a\u0301","_\u0301","😀","a😀b","𐐀𐐨","𐐀\u0301","\n\r\t\f\u000b","é.a #é.a #","-a]b"));
        Random random=new Random(2900);String alphabet="abcAB 09éÉıİkKßẞαπ\n\r\u0301";
        for(int i=0;i<35;i++){StringBuilder value=new StringBuilder();for(int j=0,n=random.nextInt(10);j<n;j++)value.append(alphabet.charAt(random.nextInt(alphabet.length())));inputs.add(value.toString());}
        inputs.addAll(List.of("µΜμ","åÅÅ","\u00b7","\u2160","\u200d","\ue000","\u0378","\u0085","a#b","a]#-b","\u07ff","\uffff","\udbff\udfff"));
        JsonArray cases=new JsonArray();
        Map<String,Integer> counts=new TreeMap<>();counts.put("matched",0);counts.put("unsupported",0);
        for(String pattern:patterns)for(String replacement:List.of("X","<$0>","$1!","$12","$01","$99","\\$1","\\\\$0","${x}","$&","$","\\"))for(String input:inputs) {
            String mapped=transform(pattern,replacement,input);
            JsonObject test=new JsonObject();test.addProperty("pattern",pattern);test.addProperty("replacement",replacement);test.addProperty("input",input);test.add("expectedUTF16",units(mapped));
            String boundary=boundary(pattern,replacement,input,mapped);test.addProperty("compatibilityBoundary",boundary);counts.merge(boundary.isEmpty()?"matched":"unsupported",1,Integer::sum);cases.add(test);
        }
        addNamedCharacterCases(cases, counts);
        JsonObject result=new JsonObject();result.addProperty("source","Ranger 2.9.0 RegEx; deterministic seed 2900");result.addProperty("javaVersion",System.getProperty("java.runtime.version"));result.add("counts",JSON.toJsonTree(counts));result.add("cases",cases);System.out.println("JAVA_PATTERN_GENERATED "+cases.size()+" "+counts);return result;
    }

    private static void addNamedCharacterCases(JsonArray cases, Map<String,Integer> counts) {
        List<String> patterns = List.of(
            "\\N{grinning face}", "[\\N{GRINNING FACE}-\\N{GRINNING CAT FACE WITH SMILING EYES}]",
            "[^\\N{GRINNING FACE}]", "\\N{LATIN SMALL LETTER SHARP S}", "(?iu)\\N{LATIN SMALL LETTER SHARP S}",
            "(?iu)\\N{LATIN SMALL LETTER SHARP S}a", "(?iu)[\\N{LATIN SMALL LETTER SHARP S}]",
            "(?iu)[\\N{LATIN SMALL LETTER SHARP S}-\\N{LATIN SMALL LETTER SHARP S}]",
            "(?i)\\N{latin capital letter a}", "\\N{\tLatin Capital Letter A }", "(?x)\\N {LATIN CAPITAL LETTER A}",
            "(?x)\\N{ LATIN CAPITAL LETTER A }", "(?x)\\N{LATIN #comment\n CAPITAL LETTER A}",
            "\\N{latin capital letter ı}", "\\N{latin ſmall letter i}", "\\N{LATIN CAPITAL LETTER  A}",
            "\\N{\u00a0LATIN CAPITAL LETTER A}", "\\N{CJK UNIFIED IDEOGRAPHS 4E00}",
            "[\\N{CJK UNIFIED IDEOGRAPHS 4E00}-\\N{CJK UNIFIED IDEOGRAPHS 4E02}]",
            "\\N{HANGUL SYLLABLES AC00}", "\\N{HANGUL SYLLABLE GA}",
            "\\N{PRIVATE USE AREA E001}", "\\N{PRIVATE USE AREA 0E001}", "\\N{PRIVATE USE AREA E0000}",
            "\\N{SUPPLEMENTARY PRIVATE USE AREA B 10FFFD}", "\\N{UNASSIGNED 378}",
            "\\N{BASIC LATIN 41}", "\\N{NO SUCH NAME}", "\\N{}", "\\N", "\\N{", "[\\N{", "\\N{NO SUCH NAME}a",
            "\\N{HIGH SURROGATES D83D}", "[\\N{LOW SURROGATES DE00}]");
        for (String pattern : patterns) {
            boolean isolatedSurrogate = pattern.contains("SURROGATES");
            for (String input : List.of("AaIıiſ", "ßaẞa", "😀😸😀", "一丁丂七", "가각", "\ue001\ue002", "\udbff\udffd", "")) {
                for (String replacement : List.of("X", "<$0>")) {
                    JsonObject test = new JsonObject();
                    test.addProperty("pattern", pattern);
                    test.addProperty("replacement", replacement);
                    test.addProperty("input", input);
                    test.add("expectedUTF16", units(transform(pattern, replacement, input)));
                    test.addProperty("compatibilityBoundary", isolatedSurrogate ? "pattern" : "");
                    counts.merge(isolatedSurrogate ? "unsupported" : "matched", 1, Integer::sum);
                    cases.add(test);
                }
            }
        }
    }
    private static String boundary(String pattern,String replacement,String input,String mapped) {
        if(UNSUPPORTED.contains(pattern))return "pattern";
        if(pattern.equals("\\b{g}"))return "";
        if(input.codePoints().noneMatch(cp->cp>0xffff))return "";
        if(Set.of("^","$","\\A","\\Z","\\z","\\b","\\B","(?=a)").contains(pattern)) {
            return mapped.codePoints().anyMatch(cp -> cp >= 0xd800 && cp <= 0xdfff) ? "UTF16-unpaired-result" : "";
        }
        if(pattern.contains("\\B"))return "UTF16-nonboundary";
        if(!replacement.isEmpty())try {Matcher m=Pattern.compile(pattern).matcher(input);while(m.find())if(m.start()==m.end())return "UTF16-empty-match";}catch(PatternSyntaxException ignored){}
        return "";
    }
}
