package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.apache.ranger.ugsyncutil.transform.RegEx;

/** Compares the exact UTF-16 principal returned by the Ranger plug-in for unpaired surrogates. */
public final class Utf16PatternParity {
    static void decisions(GreenplumParity runner) throws Exception {
        for (String file : List.of("compound_utf16/http","canonical_units/unit-http",
                                  "canonical_units/codepoint-http","supplementary/http"))
            IdentityParity.mappedWireAccess(runner,file);
    }

    private static String text(String hex) {
        var units = new StringBuilder();
        for (int i=0; i<hex.length(); i+=4) units.append((char)Integer.parseInt(hex.substring(i,i+4),16));
        return units.toString();
    }

    private static String hex(String input) {
        var units = new StringBuilder();
        var format = java.util.HexFormat.of();
        for (int i=0; i<input.length(); i++) units.append(format.toHexDigits(input.charAt(i)));
        return units.toString();
    }

    private static void corpus(NameMappingParity runner, Path file) throws IOException {
        JsonObject suite = JsonParser.parseString(Files.readString(file)).getAsJsonObject();
        var inputs = new ArrayList<String>();
        for (var input : suite.getAsJsonArray("inputs")) inputs.add(text(input.getAsString()));
        int equal=0, diagnosed=0, different=0, patterns=0;
        boolean onlyBehind=Boolean.getBoolean("ranger.utf16.lookbehindOnly");
        for (var entry : suite.getAsJsonArray("patterns")) {
            String pattern = entry.getAsJsonObject().get("source").getAsString();
            if (onlyBehind && !(pattern.contains("(?<=") || pattern.contains("(?<!"))) continue;
            patterns++;
            var replacement = Pattern.compile(pattern).matcher("").groupCount()==0 ? "<$0>" : "<$0/$1>";
            var rules = List.of("s~"+pattern+"~"+replacement+"~");
            var original = new RegEx();
            original.init("principal",rules,"~");
            var result = runner.transform(NameMappingParity.rules("~",rules),inputs,"en");
            int errors=0, rejected=0;
            String first="";
            for (int i=0; i<inputs.size(); i++) {
                var actual = result.isJsonObject() ? result : result.getAsJsonArray().get(i);
                String expected = original.transform(inputs.get(i));
                if (actual.isJsonObject()) {
                    if (!actual.getAsJsonObject().has("error")) throw new AssertionError("Invalid native response: "+actual);
                    rejected++;
                    if (first.isEmpty()) first=actual.toString();
                }
                else if (actual.getAsString().equals(expected)) equal++;
                else { errors++; if (errors==1) first=hex(inputs.get(i))+" actual="+hex(actual.getAsString())+" expected="+hex(expected); }
            }
            diagnosed+=rejected; different+=errors;
            if (errors+rejected>0) System.out.printf("UTF16 %s : %d diagnosed, %d different. %s%n",pattern,rejected,errors,first);
        }
        int controls=0;
        for (var entry : suite.getAsJsonArray("scalarControls")) {
            var row=entry.getAsJsonObject();
            if (onlyBehind && !(row.get("source").getAsString().contains("(?<=") || row.get("source").getAsString().contains("(?<!"))) continue;
            var rules=List.of("s~"+row.get("source").getAsString()+"~<$0>~");
            var actual=runner.transform(NameMappingParity.rules("~",rules),List.of(text(row.get("input").getAsString())),"en");
            if (actual.isJsonArray() && actual.getAsJsonArray().get(0).isJsonPrimitive() &&
                    hex(actual.getAsJsonArray().get(0).getAsString()).equals(row.get("output").getAsString())) controls++;
            else throw new AssertionError("UTF-16 scalar control "+entry+" got "+actual);
        }
        String filename=file.getFileName().toString();
        int expected=Map.of("compound_utf16.json",19152,"canonical_units.json",15580,"supplementary_utf16.json",34370).get(filename);
        System.out.printf("UTF16 %s: %d equal, %d diagnosed, %d different; %d scalar controls%n",filename,equal,diagnosed,different,controls);
        if (onlyBehind) expected=patterns*inputs.size();
        if (equal!=expected || diagnosed+different!=0) throw new AssertionError("UTF-16 transform mismatch in "+file);
    }

    public static void main(String[] args) throws Exception {
        var proc = new ProcessBuilder(args[0]).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        var logger=(ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        var old=logger.getLevel();
        try {
            logger.setLevel(ch.qos.logback.classic.Level.OFF);
            var runner=new NameMappingParity(proc);
            for (int i=1;i<args.length;i++) corpus(runner,Path.of(args[i]));
        } finally { logger.setLevel(old); proc.destroyForcibly(); }
    }
}
