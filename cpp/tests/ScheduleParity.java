package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.apache.ranger.plugin.model.RangerValiditySchedule;
import org.apache.ranger.plugin.model.validation.RangerValidityScheduleValidator;
import org.apache.ranger.plugin.model.validation.ValidationFailureDetails;
import org.apache.ranger.plugin.policyevaluator.RangerValidityScheduleEvaluator;

import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.time.zone.ZoneRulesProvider;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/** Direct comparisons for the two policy-path calendar classes, including validator diagnostics. */
public final class ScheduleParity {
    static final Gson JSON = new Gson();
    record Row(String name, JsonObject input, String bits, int failures) {}

    static Row observe(String name, JsonArray schedules, long[] times, long reference) {
        List<ValidationFailureDetails> failures = new ArrayList<>();
        List<RangerValidityScheduleEvaluator> evaluators = new ArrayList<>();
        for (JsonElement spec : schedules) {
            var raw = JSON.fromJson(spec,RangerValiditySchedule.class);
            var accepted = new RangerValidityScheduleValidator(raw).validate(failures);
            if (accepted != null) evaluators.add(new RangerValidityScheduleEvaluator(accepted));
        }
        StringBuilder bits = new StringBuilder();
        for (long time : times) {
            boolean applies = failures.isEmpty() && evaluators.stream().anyMatch(e -> e.isApplicable(time));
            bits.append(applies ? '1' : '0');
        }
        return row(name,schedules,times,reference,bits.toString(),failures.size());
    }

    static Row row(String name, JsonArray schedules, long[] times, long reference, String bits, int failures) {
        JsonObject input = new JsonObject();
        input.add("schedules",schedules);
        input.add("at",JSON.toJsonTree(times));
        input.addProperty("reference",reference);
        return new Row(name,input,bits,failures);
    }

    static int verify(String probe, String zone, List<Row> rows, Path work) throws Exception {
        Path in = work.resolve("calendar-input.jsonl"), out = work.resolve("calendar-output.jsonl");
        Files.write(in, rows.stream().map(r -> r.input.toString()).toList());
        var pb = new ProcessBuilder(probe).redirectInput(in.toFile()).redirectOutput(out.toFile())
                .redirectError(ProcessBuilder.Redirect.INHERIT);
        pb.environment().put("TZ",zone);
        var child = pb.start();
        if (!child.waitFor(90,TimeUnit.SECONDS)) { child.destroyForcibly(); throw new AssertionError("calendar probe timed out"); }
        if (child.exitValue()!=0) throw new AssertionError("calendar probe exit "+child.exitValue());
        List<String> lines = Files.readAllLines(out);
        if (lines.size()!=rows.size()) throw new AssertionError("calendar rows "+lines.size()+"/"+rows.size());
        int checks=0;
        for(int i=0;i<rows.size();++i) {
            var expected=rows.get(i);
            var actual=JsonParser.parseString(lines.get(i)).getAsJsonObject();
            if(actual.get("errors").getAsInt()!=expected.failures || !actual.get("bits").getAsString().equals(expected.bits)) {
                throw new AssertionError(zone+" "+expected.name+" expected "+expected.failures+" "+expected.bits+
                        " got "+actual+" on "+expected.input);
            }
            checks+=expected.bits.length();
        }
        return checks;
    }

    public static void main(String[] args) throws Exception {
        String probe=args[0];
        Path fixtures=Path.of(args[1]), work=Path.of(args[2]);
        if (args.length == 4 && args[3].equals("--history")) {
            historical(probe, work);
            return;
        }
        var rows = new ArrayList<Row>();
        String pacific="America/Los_Angeles";
        TimeZone.setDefault(TimeZone.getTimeZone(pacific));
        var format = new SimpleDateFormat("yyyyMMdd-HH:mm:ss.SSSZ");
        for(String suite:List.of("valid","invalid","valid-and-applicable")) {
            var cases = JsonParser.parseString(Files.readString(fixtures.resolve("test-validity-schedules-"+suite+".json"))).getAsJsonArray();
            for(JsonElement elem:cases) {
                var test=elem.getAsJsonObject();
                long at=format.parse(test.get("accessTime").getAsString()).getTime();
                var expected=test.getAsJsonObject("result");
                var row=observe(test.get("name").getAsString(),test.getAsJsonArray("validitySchedules"),new long[]{at},at);
                if ((row.failures==0)!=expected.get("isValid").getAsBoolean() ||
                        row.failures!=expected.get("validationFailureCount").getAsInt() ||
                        row.bits.equals("1")!=expected.get("isApplicable").getAsBoolean()) throw new AssertionError(row.name);
                rows.add(row);
            }
        }
        int upstream=verify(probe,pacific,rows,work);

        var generated=JsonParser.parseString(new ScheduleCalendarOracle().clockChangeObservations().toString()).getAsJsonArray();
        Map<String,List<Row>> zones=new TreeMap<>();
        for(JsonElement elem:generated) {
            var test=elem.getAsJsonObject();
            var schedules=new JsonArray();
            schedules.add(test.get("schedule"));
            long first=test.get("first").getAsLong();
            String bits=test.get("applicable").getAsString();
            long[] times=new long[bits.length()];
            for(int i=0;i<times.length;++i) times[i]=first+i*900000L;
            String zone=test.get("zone").getAsString();
            zones.computeIfAbsent(zone,z->new ArrayList<>()).add(row("DST "+schedules,schedules,times,first,bits,0));
        }
        int dst=0;
        for(var e:zones.entrySet()) dst+=verify(probe,e.getKey(),e.getValue(),work);

        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        var offsets=JsonParser.parseString(Files.readString(fixtures.resolve("../../greenplum/timezones/valid-zones.json"))).getAsJsonObject();
        rows.clear();
        for(var entry:offsets.entrySet()) {
            for(int i=0;i<2;++i) {
                String date=i==0?"2027/01/05":"2027/07/05";
                long utc=Instant.parse(date.replace('/','-')+"T14:00:00Z").toEpochMilli();
                var zone=entry.getKey();
                long start=utc-entry.getValue().getAsJsonArray().get(i).getAsLong()*1000L;
                var spec=new JsonObject();
                spec.addProperty("startTime",date+" 14:00:00");
                spec.addProperty("endTime",date+" 14:01:00");
                spec.addProperty("timeZone",zone);
                var schedules=new JsonArray(); schedules.add(spec);
                var observation=observe(zone,schedules,new long[]{start-1,start,start+60000,start+60001},start);
                if (!observation.bits.equals("0110")) {
                    String tzdata = ZoneRulesProvider.getVersions("UTC").lastKey();
                    throw new AssertionError("Unexpected calendar boundary for " + zone + " on " + date
                            + " (java.version=" + System.getProperty("java.version") + ", tzdata=" + tzdata
                            + ", reference tzdata=2026e)");
                }
                rows.add(observation);
            }
        }
        int boundaries=verify(probe,"UTC",rows,work);
        if(upstream!=47 || dst!=69360 || offsets.size()!=594 || boundaries!=4752) throw new AssertionError("Incomplete calendar corpus");
        System.out.printf("Calendar parity: %d Apache cases, %d DST decisions, %d named-zone boundaries (%d IDs).%n",
                upstream,dst,boundaries,offsets.size());
    }

    private static void historical(String probe, Path work) throws Exception {
        String zone = TimeZone.getDefault().getID();
        var format = new SimpleDateFormat("yyyy/MM/dd HH:mm:ss");
        format.setLenient(false);
        var rows = new ArrayList<Row>();
        for (String date : List.of("0001/01/01","1000/02/29","1500/02/29","1501/02/29","1582/10/04",
                "1582/10/05","1582/10/10","1582/10/14","1582/10/15","1600/02/29","1700/02/29",
                "1850/01/01","1899/12/31","1900/01/01","10000/07/01","292278994/08/16","292278995/01/01")) {
            var spec = new JsonObject();
            String start = date + " 12:00:00";
            spec.addProperty("startTime", start);
            spec.addProperty("endTime", date + " 12:01:00");
            spec.addProperty("timeZone", zone);
            var schedules = new JsonArray();
            schedules.add(spec);
            try {
                long at = format.parse(start).getTime();
                var row = observe(start, schedules, new long[]{at-1, at, at+60_000, at+60_001}, at);
                if (!row.bits.equals("0110")) throw new AssertionError(start + " " + row);
                rows.add(row);
            } catch (java.text.ParseException invalid) {
                var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(
                        RangerValidityScheduleValidator.class);
                var level = logger.getLevel();
                Row row;
                try {
                    logger.setLevel(ch.qos.logback.classic.Level.OFF);
                    row = observe(start, schedules, new long[]{0}, 0);
                } finally {
                    logger.setLevel(level);
                }
                if (row.failures != 2) throw new AssertionError("Expected strict rejection of both bounds: " + row);
                rows.add(row);
            }
        }
        System.out.printf("Calendar history: %d boundaries for %s (%d dates).%n", verify(probe, zone, rows, work),
                zone, rows.size());
    }
}
