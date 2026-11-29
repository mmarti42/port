package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TimeZone;
import java.util.TreeMap;
import java.util.TreeSet;
import org.apache.ranger.authorization.hadoop.config.RangerPluginConfig;
import org.apache.ranger.authz.embedded.RangerAuthzConfig;
import org.apache.ranger.plugin.util.ScriptEngineUtil;

import static org.junit.Assert.assertEquals;

public final class HistoricalTagDateOracle {
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        Properties properties = new Properties();
        try (var stream = Files.newInputStream(dir.resolve("embedded.properties"))) {
            properties.load(stream);
        }
        boolean plugin = args[1].equals("plugin");
        if (!plugin) properties = new RangerAuthzConfig(properties).getServiceProperties("gpdb_dev", "greenplum");
        var config = new RangerPluginConfig("greenplum", "gpdb_dev", "ranger", properties);
        String key = "ranger.plugin.tag.attr.additional.date.formats";
        assertEquals(plugin ? "dd.MM.yyyy" : null, config.get(key));
        RangerRequestScriptEvaluator.init(config);
        var request = new RangerAccessRequestImpl();
        request.setResource(new RangerAccessResourceImpl(Map.of("database", "calendar")));
        var ctx = new RangerRequestScriptEvaluator(request, ScriptEngineUtil.createScriptEngine(null), false);
        var date = ctx.getAsDate("15.11.2026");
        assertEquals(plugin ? Long.valueOf(1794700800000L) : null, date == null ? null : date.getTime());
        if (plugin) return;
        // Compare the raw civil parse. Ranger applies a second, current local offset
        // afterwards; the HTTP fixtures check that operation through the actual plugin.
        var json = new ObjectMapper();
        var dates = json.readValue(dir.resolve("dates.json").toFile(), String[].class);
        var zones = new TreeSet<String>();
        json.readTree(dir.resolve("../timezones/valid-zones.json").toFile()).fieldNames().forEachRemaining(zones::add);
        // Store all measured IDs. Some aliases and permanent summer-time zones
        // have a JDK raw offset distinct from the offset on an arbitrary date.
        var offsets = new TreeMap<Integer,List<String>>();
        for (var name : zones) {
            int seconds = TimeZone.getTimeZone(name).getRawOffset() / 1000;
            offsets.computeIfAbsent(seconds, ignored -> new ArrayList<>()).add(name);
        }
        var rawOffsets = new StringBuilder();
        offsets.forEach((seconds, names) -> rawOffsets.append(seconds).append(' ').append(String.join(" ", names)).append('\n'));
        if (args.length == 3) Files.writeString(Path.of(args[2]), rawOffsets);
        String offsetDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(rawOffsets.toString().getBytes(StandardCharsets.UTF_8)));
        System.out.println("JDK_TAG_RAW_OFFSETS " + zones.size() + " IDs: " + offsetDigest);
        assertEquals(Files.readString(dir.resolve("raw-offsets.sha256")).trim(), offsetDigest);
        var digest = MessageDigest.getInstance("SHA-256");
        for (var zone : zones) {
            var parsers = new ArrayList<SimpleDateFormat>();
            for (var pattern : List.of("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", "yyyy/MM/dd")) {
                var parser = new SimpleDateFormat(pattern, Locale.US);
                parser.setTimeZone(TimeZone.getTimeZone(zone));
                parser.setLenient(false);
                parsers.add(parser);
            }
            for (var input : dates) {
                Long value = null;
                for (var parser : parsers) {
                    try { value = parser.parse(input).getTime(); break; }
                    catch (ParseException ignored) { }
                }
                String row = zone + "\t" + input + "\t" + value + "\n";
                digest.update(row.getBytes(StandardCharsets.UTF_8));
            }
        }
        String actual = HexFormat.of().formatHex(digest.digest());
        System.out.println("TAG_DATE_HISTORY " + zones.size() + " zones x " + dates.length + " dates: " + actual);
        assertEquals(Files.readString(dir.resolve("history.sha256")).trim(), actual);
    }
}
