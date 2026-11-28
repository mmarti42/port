package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.ranger.plugin.model.RangerValiditySchedule;
import org.apache.ranger.plugin.model.validation.RangerValidityScheduleValidator;
import org.apache.ranger.plugin.model.validation.ValidationFailureDetails;
import org.junit.Test;
import java.nio.file.Path;
import java.time.zone.ZoneRulesProvider;
import java.util.*;

import static org.junit.Assert.assertEquals;

public final class PinnedZoneOracle {
    static final long JANUARY = 1799157600000L;
    static final long JULY = 1814796000000L;

    static boolean valid(String zone) {
        var schedule = new RangerValiditySchedule("2027/01/01 01:00:00", "2027/12/31 23:00:00", zone, List.of());
        var failures = new ArrayList<ValidationFailureDetails>();
        new RangerValidityScheduleValidator(schedule).validate(failures);
        return failures.isEmpty();
    }

    @Test public void validityScheduleZoneOffsets() throws Exception {
        Map<String,List<Integer>> observed = new TreeMap<>();
        for (String name : TimeZone.getAvailableIDs()) {
            if (!valid(name)) continue;
            TimeZone zone=TimeZone.getTimeZone(name);
            observed.put(name,List.of(zone.getOffset(JANUARY)/1000,zone.getOffset(JULY)/1000));
        }
        var expected = new ObjectMapper().readValue(Path.of("/fixtures/timezones/valid-zones.json").toFile(),
                new TypeReference<Map<String,List<Integer>>>() {});
        assertEquals(expected, observed);
        for (String name : List.of("Factory","ROC","GMT+0","GMT-0","\u00a0","\u202f")) {
            assertEquals(name, false, valid(name));
        }
        for (String name : List.of("", "\t", "\u001c", "\u2003")) {
            assertEquals(name, true, valid(name));
        }
        System.out.println("RANGER_ZONE_OFFSETS " + observed.size() + " IDs, JDK " + Runtime.version() +
                ", IANA " + ZoneRulesProvider.getVersions("UTC").lastKey());
    }
}
