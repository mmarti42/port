# Greenplum timezone verification

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

`PinnedZoneOracle.validityScheduleZoneOffsets` enumerates the actual Ranger validator's accepted IDs on the reference JVM. For each accepted ID, `valid-zones.json` records its observed winter and summer offsets in seconds for 5 January and 5 July 2027 at 14:00 UTC. The Java runner independently reconstructs that map during parity. The Go test checks the same 594 offset pairs and the four additional IANA file names that the JVM validator rejects. In the former Docker build 583 pairs matched.

The two HTTP fixtures exercise a validity-scheduled SELECT policy, an explicit-zone JavaScript interval, a process-local JavaScript interval, and Java's UTC fallback for ROC. Each contains 24 calls to the real Ranger PDP. With IANA 2026e, 10:30 on 5 January in Vancouver is 17:30 UTC. A reader is granted SELECT inside the local morning window. The old rules give 18:30 UTC for the same wall time and change the authorization decision. The HTTP suite runs with the JVM's local zone set first to UTC, then to America/Vancouver; the Go side checks both configuration installation and cache restore.

```sh
docker compose run --rm dev go test -count=1 -v ./internal/tzdb ./internal/validityschedule ./internal/pdprest -run 'TestPinnedAndOverriddenZone|TestRanger2026eZoneOffsets|TestGreenplumPinnedZoneHTTP'
docker compose --profile verification run --rm --build parity
printf '%s\n' '{"user":"reader","accessType":"select","resource":{"elements":{"database":"localclock"}},"accessTime":"2027-01-05T17:30:00Z"}' | docker compose --profile tools run --rm --build -T -e TZ=America/Vancouver check-access -service gpdb_dev -policies /data/testdata/greenplum/timezones/policies.json
```

[Timezone source and rebuild](../../../../internal/tzdb/README.md)
