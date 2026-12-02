package org.apache.ranger.plugin.policyengine;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.ranger.ugsyncutil.transform.RegEx;

/** Replays the JDK find traces and compares every observable native capture and principal. */
final class GraphemeLoopStateParity {
    private record Pair(String pattern, String hex) {}
    private record Step(String operation, String match) {}

    static void run(NameMappingParity runner, Path fixtures) throws Exception {
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger("org.apache.ranger.ugsyncutil.transform");
        var level = logger.getLevel();
        try {
            // Some searches throw inside the JDK; Ranger catches and logs those.
            // Still check the exception outcome and the final string.
            logger.setLevel(ch.qos.logback.classic.Level.OFF);
            int errors = compare(runner, fixtures.resolve("grapheme_loop_state.tsv"), false, 949, 132);
            errors += compare(runner, fixtures.resolve("grapheme_empty_loop_state.tsv"), true, 919, 112);
            if (errors != 0) throw new AssertionError(errors+" native grapheme-loop observations differed");
        } finally { logger.setLevel(level); }
    }

    private static int compare(NameMappingParity runner, Path file, boolean empty, int rowCount, int pairCount) throws Exception {
        // The original verifier checks priorLast, last and failedPositions
        // against the live JDK, including unsuccessful searches.
        String[] args = empty ? new String[]{"verify",file.toString(),"empty"} : new String[]{"verify",file.toString()};
        GraphemeLoopStateOracle.main(args);
        Map<Pair,List<Step>> cases = new LinkedHashMap<>();
        var lines = Files.readAllLines(file);
        for (String line : lines.subList(1,lines.size())) {
            var cells = line.split("\t",-1);
            cases.computeIfAbsent(new Pair(cells[0],cells[1]), ignored -> new ArrayList<>()).add(new Step(cells[2],cells[4]));
        }
        if (lines.size()!=rowCount+1 || cases.size()!=pairCount) throw new AssertionError("Unexpected trace size in "+file);
        int searchErrors = 0, mapperErrors = 0;
        for (var entry : cases.entrySet()) {
            Pair pair = entry.getKey();
            String text = CompoundUTF16Oracle.input(pair.hex);
            Pattern pattern = Pattern.compile(pair.pattern);
            Matcher chain = pattern.matcher(text);
            var operations = new JsonArray();
            var expected = new JsonArray();
            for (Step step : entry.getValue()) {
                Matcher current;
                int offset = -1;
                if (step.operation.startsWith("find(")) {
                    offset = Integer.parseInt(step.operation.substring(5,step.operation.length()-1));
                    operations.add(offset);
                    current = pattern.matcher(text);
                } else {
                    operations.add(step.operation.equals("next(0)") ? "first" : "next");
                    current = chain;
                }
                var want = result(current,offset);
                if (!want.get("match").getAsString().equals(step.match)) throw new AssertionError("JDK drift for "+pair+"/"+step);
                expected.add(want);
            }
            JsonObject search = new JsonObject(), request = new JsonObject();
            search.addProperty("pattern",pair.pattern);
            search.addProperty("text",text);
            search.add("operations",operations);
            request.add("loopSearches",search);
            var actual = runner.query(request);
            if (!actual.isJsonArray() || actual.getAsJsonArray().size()!=expected.size())
                throw new AssertionError("Invalid native trace for "+pair+": "+actual);
            for (int i=0; i<expected.size(); i++) {
                JsonElement hit = actual.getAsJsonArray().get(i);
                if (!expected.get(i).equals(hit) && ++searchErrors<=12)
                    System.out.println("Loop trace "+pair+" "+entry.getValue().get(i).operation+
                            " JDK="+JavaJsonWriter.wire(expected.get(i).toString())+" native="+JavaJsonWriter.wire(hit.toString()));
            }
            // Bracket and delimit all saved groups to retain empty captures in the output.
            var replacement = new StringJoiner("/","<",">");
            for (int g=0; g<=chain.groupCount(); g++) replacement.add("$"+g);
            var rules = List.of("s~"+pair.pattern+"~"+replacement+"~");
            var original = new RegEx();
            original.init("principal",rules,"~");
            String want = original.transform(text);
            var mapped = runner.transform(NameMappingParity.rules("~",rules),List.of(text),"en");
            if ((!mapped.isJsonArray() || !mapped.getAsJsonArray().get(0).isJsonPrimitive() ||
                    !mapped.getAsJsonArray().get(0).getAsString().equals(want)) && ++mapperErrors<=12)
                System.out.println("Loop principal "+pair+" Ranger UTF-16="+CompoundUTF16Oracle.units(want)+" native="+JavaJsonWriter.wire(mapped.toString()));
        }
        System.out.printf("%s: %d find operations, %d Ranger names, %d search/capture and %d transform differences%n",
                file.getFileName(),rowCount,pairCount,searchErrors,mapperErrors);
        return searchErrors+mapperErrors;
    }

    private static JsonObject result(Matcher matcher, int offset) {
        var ret = new JsonObject();
        try {
            if (offset >= 0 ? matcher.find(offset) : matcher.find()) {
                ret.addProperty("match",matcher.start()+":"+matcher.end());
                var groups = new JsonArray();
                for (int i=0; i<=matcher.groupCount(); i++)
                    groups.add(matcher.group(i)==null ? "" : matcher.group(i)); // Matcher.appendReplacement
                ret.add("groups",groups);
            } else ret.addProperty("match","none");
        } catch (StringIndexOutOfBoundsException error) { ret.addProperty("match","bounds"); }
        return ret;
    }

    public static void main(String[] args) throws Exception {
        var process = new ProcessBuilder(args[0]).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try { run(new NameMappingParity(process),Path.of(args[1])); }
        finally { process.destroyForcibly(); }
    }
}
