# Pinned IANA timezone data

The reference uses Apache Ranger 2.9.0 with OpenJDK 17.0.21+9 and IANA 2026e. `zoneinfo.zip` contains 598 TZif files, byte-for-byte from the Python Software Foundation's tzdata 2026.5 wheel. Entries are ordered by name and use ZIP's stored method. The archive SHA-256 is `39092b86ce0712bea1515594df2e94a67eb17b22bc9e1fdbc19a9e02a45dd17e`. The wheel SHA-256 is `b683bd1b6659ddcd810ff02ad09ba821d4bf1065072805063eb35c49617905ac`. The wheel's copyright notice and Apache 2.0 license accompany this directory. [Package release](https://pypi.org/project/tzdata/2026.5/) · [IANA release data](https://data.iana.org/time-zones/releases/tzdata2026e.tar.gz) · [License notice](LICENSE) · [Full license](LICENSE_APACHE)

To reproduce, place the wheel at `out/tzdata-2026.5-py2.py3-none-any.whl` and run from the repository root:

```sh
docker compose run --rm dev go run internal/tzdb/generate.go -wheel out/tzdata-2026.5-py2.py3-none-any.whl -out out/tzdb-rebuilt
```

The generator verifies the wheel hash and every TZif file, and writes the archive and licenses. The compiled PDP and check-access binaries embed the archive. The shipped images also install its files under `/usr/share/zoneinfo` so the standard Go process-local clock uses these rules for an explicit `TZ=America/Vancouver`. The library leaves the process environment and `time.Local` unchanged.

For named lookups, a valid matching entry in an explicit `ZONEINFO` directory or uncompressed ZIP takes precedence, even if the embedded zone was previously cached. A missing or unreadable override entry falls back to the embedded database. In a standalone binary the local clock follows the operating system, `TZ` or the application's own assignment to `time.Local`. To select pinned local rules without changing system data on Unix, extract a TZif file and set `TZ` to its absolute path. The Java validity-schedule validator and script API apply their usual ID and alias rules before resolving region data.

A Ranger installation on a JVM with different tzdb data can decide differently at a scheduled boundary. On that JVM the release key is available from `java.time.zone.ZoneRulesProvider.getVersions("UTC").lastKey()`. The corpus checks January and July 2027 for every ID accepted by the reference validator. [Verification fixtures](../../testdata/greenplum/timezones)
