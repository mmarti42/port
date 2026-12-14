# Часовые пояса ICU4C

Движок использует правила часовых поясов ICU. При штатном запуске источником служат системные данные ICU. В тестах CTest, Java и GP6 используется IANA 2026e для сверки с Temurin 17.0.21+9. Разница версий может изменить решение. Например, для 5 января 2027 года в Ванкувере правила 2026e дают UTC−7, а 2024b дают UTC−8.

## Запуск

Выполните из корня репозитория до запуска тестового процесса. В CTest и `test/pdp/verify.sh` путь к данным задаётся автоматически. Для тестов расписаний в GP6 задайте переменные в окружении координатора до его запуска.

```sh
(cd test/tzdb && sha256sum -c SHA256SUMS)
export ICU_TIMEZONE_FILES_DIR="$PWD/test/tzdb/icu"
export TZ=UTC
```

Для отдельного координатора скопируйте четыре файла из [icu](icu/) в доступный ему каталог и укажите абсолютный путь в окружении службы до запуска GP6. ICU читает эти настройки при инициализации процесса. Устанавливайте `TZ` в часовой пояс эталонной JVM. Для проверки версии IANA в Java используйте `java.time.zone.ZoneRulesProvider.getVersions("UTC").lastKey()`.

## Происхождение данных

В каталоге `icu/` находятся неизменённые файлы `zoneinfo64.res`, `timezoneTypes.res`, `metaZones.res` и `windowsZones.res` из официальной поставки ICU для little-endian. Для обновления замените комплект целиком, обновите [SHA256SUMS](SHA256SUMS) и проверьте границы доступа с соответствующей версией Java. [Данные ICU 2026e](https://github.com/unicode-org/icu-data/tree/main/tzdata/icunew/2026e/44/le) · [Обновление данных ICU](https://unicode-org.github.io/icu/userguide/datetime/timezone/) · [Уведомление Unicode](../../README.md#использование-icu)

Список имён зон и базовых смещений JDK входит в `sdp_authz.so`. Он используется для проверки имён и исторических дат. Переходы на летнее и зимнее время рассчитывает ICU. [Смещения JDK](../../src/data/tzdb/jdk17-raw-offsets.txt) · [Тестовые границы](../pdp/greenplum/timezones/valid-zones.json) · [Сверка с Java](../pdp/README.md#сравнение-с-java)
