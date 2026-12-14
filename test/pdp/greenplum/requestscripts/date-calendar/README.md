# Ranger script calendar fixtures

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

The fixture runs the released Ranger 2.9.0 in four fresh JVMs with process-local time zones UTC, America/New_York, Europe/Berlin and Australia/Lord_Howe. Separate JVMs preserve the same default zone for RangerTimeRangeChecker's static offset and its thread-local SimpleDateFormat instances.

Each timezone has 108 range rows (27 text values × four requested time zones) and 24 tag-date rows. The order matches the input arrays in `fields.json`. Every range row gives the parsed epoch millisecond and four condition bits at its previous, exact and following millisecond. The bits represent After, Before, Between with the tested lower bound, and Between with the tested upper bound. For an invalid bound the first field is −1 and comparisons use a fixed modern access time.

Tag rows give the parsed date after adding back the process zone's offset at evaluation time. This removes the seasonal change from Ranger’s `StringUtil.getUTCDateForLocalDate` when recording the fixture. A null marks an invalid date. Java checks `getAsDate` against `getTagAttributeAsDate`. The three masks record the named-tag and current-tag forms of `isAccessedAfter` and `isAccessedBefore` at the preceding, equal and following millisecond.

Both HTTP fixtures exercise the released Ranger REST resource with Greenplum policies and a CALENDAR tag snapshot. The 24 requests run once in UTC and once in New York. The Go tests compare the complete expected response after installation and again after cache restore.

The default `yyyy/MM/dd` and `ATLAS_DATE_FORMAT` tag formats are covered. Configurable additional Java date format strings and historic dates spanning the Gregorian cutover are outside this fixture.

```sh
docker compose run --rm dev go test ./internal/policyevaluator ./internal/pdprest -run 'Test(ScriptCalendarAgainstRanger|GreenplumScriptCalendarHTTP)' -v
docker compose --profile verification run --rm --build parity
```
