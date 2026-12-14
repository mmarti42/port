# Pinned IANA timezone data

The reference runs Apache Ranger 2.9.0 on OpenJDK 17.0.21+9 with IANA 2026e. `zoneinfo.zip` contains 598 TZif files from the Python Software Foundation's tzdata 2026.5 wheel. The files are sorted by name and stored without compression. The archive SHA-256 is `39092b86ce0712bea1515594df2e94a67eb17b22bc9e1fdbc19a9e02a45dd17e`. The wheel SHA-256 is `b683bd1b6659ddcd810ff02ad09ba821d4bf1065072805063eb35c49617905ac`. [Package release](https://pypi.org/project/tzdata/2026.5/) · [Archive generator at the original revision](https://github.com/mmarti42/port/blob/2af2d8d/internal/tzdb/generate.go) · [tzdata notice and Apache License 2.0](../../README.md#уведомления-о-сторонних-компонентах)

The native tests unpack the archive into a temporary directory and set `TZDIR`. The GP6 lab uses `/opt/gp-pdp/zoneinfo`. The build also consumes JDK raw offsets from [jdk17-raw-offsets.txt](../../src/data/tzdb/jdk17-raw-offsets.txt). [Native tests](../pdp/README.md) · [GP6 image](../../Dockerfile)

A Ranger installation on a JVM with different timezone data can decide differently at a scheduled boundary. On that JVM the release is available from `java.time.zone.ZoneRulesProvider.getVersions("UTC").lastKey()`. The reference corpus checks January and July 2027 for every zone accepted by the validator. [Verification fixtures](../pdp/greenplum/timezones)
