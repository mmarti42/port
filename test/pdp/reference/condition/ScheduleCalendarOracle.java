package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.plugin.model.RangerValidityRecurrence;
import org.apache.ranger.plugin.model.RangerValidityRecurrence.RecurrenceSchedule;
import org.apache.ranger.plugin.model.RangerValidityRecurrence.ValidityInterval;
import org.apache.ranger.plugin.model.RangerValiditySchedule;
import org.apache.ranger.plugin.policyevaluator.RangerValidityScheduleEvaluator;
import org.junit.Test;

import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.List;
import java.util.TimeZone;

public class ScheduleCalendarOracle {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    public void recurringWindowsAroundClockChanges() throws Exception {
        mapper.writeValue(Path.of("/results/java-schedule-calendar.json").toFile(), clockChangeObservations());
    }

    ArrayNode clockChangeObservations() {
        ArrayNode observations = mapper.createArrayNode();
        TimeZone previous = TimeZone.getDefault();
        try {
            observe(observations, "America/New_York", "2027-03-14", "2027-11-07");
            observe(observations, "Europe/Berlin", "2027-03-28", "2027-10-31");
            observe(observations, "Australia/Lord_Howe", "2027-04-04", "2027-10-03");
        } finally {
            TimeZone.setDefault(previous);
        }
        return observations;
    }

    private void observe(ArrayNode observations, String zone, String... dates) {
        ZoneId zoneId = ZoneId.of(zone);
        TimeZone.setDefault(TimeZone.getTimeZone(zoneId));
        for (String date : dates) {
            LocalDate transition = LocalDate.parse(date);
            long midnight = transition.atStartOfDay(zoneId).toInstant().toEpochMilli();
            long first = midnight - Duration.ofDays(1).toMillis();
            for (LocalDate start : List.of(transition.minusDays(1), transition)) {
                for (int hour = 0; hour <= 4; hour++) {
                    for (int days = 0; days <= 1; days++) {
                        String weekday = Integer.toString(1 + start.getDayOfWeek().getValue() % 7);
                        for (boolean weekly : List.of(false, true)) {
                            RecurrenceSchedule fields = new RecurrenceSchedule("30", Integer.toString(hour),
                                    weekly ? null : Integer.toString(start.getDayOfMonth()), weekly ? weekday : null,
                                    Integer.toString(start.getMonthValue()), Integer.toString(start.getYear()));
                            var recurrence = new RangerValidityRecurrence(fields, new ValidityInterval(days, 0, 30));
                            var schedule = new RangerValiditySchedule(null, null, null, List.of(recurrence));
                            ObjectNode row = observations.addObject().put("zone", zone).put("first", first);
                            row.set("schedule", mapper.valueToTree(schedule));
                            var evaluator = new RangerValidityScheduleEvaluator(schedule);
                            var applicable = new StringBuilder();
                            for (int minutes = 0; minutes <= 3 * 24 * 60; minutes += 15) {
                                long at = first + Duration.ofMinutes(minutes).toMillis();
                                applicable.append(evaluator.isApplicable(at) ? '1' : '0');
                            }
                            row.put("applicable", applicable.toString());
                        }
                    }
                }
            }
        }
    }
}
