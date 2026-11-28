package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.plugin.contextenricher.RangerTagForEval;
import org.apache.ranger.plugin.model.RangerTag;
import org.apache.ranger.plugin.policyresourcematcher.RangerPolicyResourceMatcher.MatchType;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerTimeRangeChecker;
import org.apache.ranger.plugin.util.ScriptEngineUtil;

import java.nio.file.Path;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

import static org.junit.Assert.assertEquals;

/** Run once per process-local timezone, before Ranger caches its formatters. */
public final class ScriptCalendarOracle {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final javax.script.ScriptEngine ENGINE = ScriptEngineUtil.createScriptEngine(null);

    public static void main(String[] args) throws Exception {
        // Invalid calendar dates are expected null/false cases in this child JVM.
        for (Class<?> type : List.of(RangerTimeRangeChecker.class, RangerRequestScriptEvaluator.class)) {
            ((ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(type))
                    .setLevel(ch.qos.logback.classic.Level.OFF);
        }
        var tests = JSON.readTree(Path.of(args[0]).toFile());
        var zone = TimeZone.getDefault();
        ObjectNode out = JSON.createObjectNode();
        ArrayNode ranges = out.putArray("ranges");
        var parse = RangerTimeRangeChecker.class.getDeclaredMethod("parseDateTime", String.class, TimeZone.class);
        parse.setAccessible(true);
        for (var text : tests.path("ranges")) {
            for (var adjust : tests.path("adjust")) {
                String s = text.asText(), id = adjust.asText();
                long time = (Long) parse.invoke(null, s, id.isEmpty() ? null : TimeZone.getTimeZone(id));
                long center = time == -1L ? 1801440000000L : time;
                var row = ranges.addArray();
                row.add(time);
                for (long delta : List.of(-1L, 0L, 1L)) {
                    var ctx = context(center + delta, s);
                    int result = (ctx.isAccessTimeAfter(s, id) ? 1 : 0)
                            | (ctx.isAccessTimeBefore(s, id) ? 2 : 0)
                            | (ctx.isAccessTimeBetween(s, "2030/1/1", id) ? 4 : 0)
                            | (ctx.isAccessTimeBetween("2020/1/1", s, id) ? 8 : 0);
                    row.add(result);
                }
            }
        }
        ArrayNode tags = out.putArray("tags");
        for (var text : tests.path("tags")) {
            String s = text.asText();
            var ctx = context(0L, s);
            Date value = ctx.getAsDate(s);
            assertEquals(s, value, ctx.getTagAttributeAsDate("CALENDAR", "until"));
            var row = tags.addArray();
            // StringUtil.getUTCDateForLocalDate uses the current offset.
            // Remove that seasonal term for fixture stability.
            if (value == null) row.addNull();
            else row.add(value.getTime() + zone.getOffset(System.currentTimeMillis()));
            long center = value == null ? 1801440000000L : value.getTime();
            for (long delta : List.of(-1L, 0L, 1L)) {
                ctx = context(center + delta, s);
                int result = (ctx.isAccessedAfter("CALENDAR", "until") ? 1 : 0)
                        | (ctx.isAccessedBefore("CALENDAR", "until") ? 2 : 0)
                        | (ctx.isAccessedAfter("until") ? 4 : 0)
                        | (ctx.isAccessedBefore("until") ? 8 : 0);
                row.add(result);
            }
        }
        if (args.length == 2) {
            JSON.writeValue(Path.of(args[1]).toFile(), out);
        } else {
            assertEquals(zone.getID(), tests.path("expected").path(zone.getID()), JSON.readTree(JSON.writeValueAsBytes(out)));
        }
        System.out.printf("RANGER_SCRIPT_CALENDAR %s %d ranges, %d tag dates%n", zone.getID(), ranges.size(), tags.size());
    }

    private static RangerRequestScriptEvaluator context(long millis, String value) {
        var r = new RangerAccessRequestImpl();
        r.setResource(new RangerAccessResourceImpl(Map.of("database", "calendar")));
        r.setUser("reader");
        r.setAccessType("select");
        r.setAccessTime(new Date(millis));
        var tag = new RangerTagForEval(new RangerTag("CALENDAR", Map.of("until", value)), MatchType.SELF);
        RangerAccessRequestUtil.setRequestTagsInContext(r.getContext(), Set.of(tag));
        RangerAccessRequestUtil.setCurrentTagInContext(r.getContext(), tag);
        return new RangerRequestScriptEvaluator(r, ENGINE, false);
    }
}
