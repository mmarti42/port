# Проверки и добавление паритета

Для C++-движка используйте `docker compose --profile verification run --rm --build cpp-parity`. Изменение поведения требует прогона одного и того же снимка и запросов в нативном движке и Apache Ranger 2.9.0. Случаи с отключённым JavaScript проверяются по контракту проекта. [Интерфейс и ручной запуск](../../cpp/README.md) · [Карта классов](../../cpp/CLASS-MAP.md)

Для локализации расхождения передайте имя набора, например `docker compose run --rm --build -e RANGER_CPP_PARITY_SUITE=interactions cpp-parity`. Есть наборы `acl`, `audit`, `cache`, `composite`, `conditions`, `enrichers`, `geo`, `graphemes`, `hierarchies`, `identity`, `interactions`, `loop-state`, `matchers`, `names`, `scope`, `stock`, `subjects`, `tags`, `tokens`, `transforms`, `utf16`, `zones`. Полная команда запускает также календарные проверки, прямое сравнение преобразованных имён и тест API с несколькими читателями. Счётчики решений, ACL, отказов по JavaScript, диагностик для RegEx и календарных наблюдений измеряют разные результаты. Сохраняйте их раздельно в отчёте. [Точка входа](../../cpp/tests/verify.sh) · [Стенд Ranger](../../cpp/tests/GreenplumParity.java)

На текущем дереве запускайте `docker compose run --rm dev`. При изменении проверки доступа сверяйте декларативные политики с Ranger, а скриптовые — с контрактом `DENY` / `JavaScript execution is disabled`. Проверяйте policy ID, версию, решение для каждого права, аудит и отсутствие маски или фильтра у отклонённого доступа. Добавляйте контроль с тем же пользователем и статической политикой в том же снимке. [Пример политики и запроса](../users/policies.md#javascript-в-политиках-greenplum)

## Вызов PDP из процесса Greenplum 6

Для публикации политик в DSM запустите проект Compose из `greenplum/dsm-runtime` и его `verify.py`. Драйвер меняет политику через Ranger Admin, сопоставляет версию и размер образа с фактическим объектом в `/dev/shm`, проверяет решение удержанного поколения и следующее решение в открытой SQL-сессии. Отдельные сценарии проверяют `dsm_resize()`, ответ 304 и повторную публикацию после `ENOSPC`. [Команды и границы проверки DSM](../../greenplum/dsm-runtime/README.md) · [Драйвер](../../greenplum/dsm-runtime/verify.py)

Для изменений Kerberos в нативном загрузчике запустите отдельный проект `greenplum/dsm-runtime/kerberos`. Проверьте начальный 200, штатный 304, отказ Ranger клиенту без права скачивания, SQLSTATE `42501`, восстановление после замены keytab и загрузку сменившейся политики после истечения первого TGT. Тест `kerberos_cache_test.py` дополнительно проверяет, что ошибка входа по keytab закрывает доступ даже при действующем внешнем кеше. [Команды Docker](../../greenplum/dsm-runtime/README.md#проверка-с-ranger-admin-в-docker) · [Интеграционный тест](../../greenplum/dsm-runtime/kerberos/verify_keytab.py) · [Проверка изоляции кеша](../../greenplum/dsm-runtime/kerberos_cache_test.py)

При изменении обработки ошибок обновления проверьте `refresh_blocked`, SQLSTATE `42501`, причину в DETAIL и `Policy ID -1`. Обязательные переходы включают холодный запуск, сбой при ранее разрешённом SELECT, ошибку во время проверки и восстановление по тому же номеру версии. В отдельном профиле `faults` адрес тестового HTTP-сервера доступен только на loopback выделенного GP6. [Порядок запуска](../../greenplum/dsm-runtime/README.md#как-повторить) · [Проверки ответов HTTP через SQL](../../greenplum/dsm-runtime/refresh_fault_test.py)

При изменении представления имён проверьте в этом же контейнере `python3 /opt/gp-pdp/dsm-tests/image_test.py`. Тест проверяет доступ после повторного отображения DSM по другому адресу, границы 63/64 байта, смешанные шаблоны, фильтры аудита и зоны. Сверка решений и ACL с Java в `cpp-parity` проходит как через обычный движок, так и через `freeze()` с массивом имён и последующий `thaw()`. Для сравнения частной памяти до и после используйте одинаковые снимки в `measure_objects.py`. [Проверки C ABI](../../greenplum/dsm-runtime/image_test.py) · [Сравнение с Java](../../cpp/tests/ResourceScopeParity.java) · [Методика измерения](../../greenplum/dsm-runtime/README.md#сколько-памяти-занимают-объекты-c-в-одном-бэкенде)

Для исключений при вычислении решения внутри воркера используйте отдельный проект Compose в `greenplum/cpp-runtime`. Протокол проверки должен содержать SQLSTATE и причину отказа, PID воркера и открытых соединений до и после события, строки на обоих сегментах и запись postmaster о причине аварии. Драйвер выполняет запросы к таблице с реальными правами GP6 и снимком из репозитория. [Команды для C++ и результаты](../../greenplum/cpp-runtime/README.md)

При изменении C ABI, загрузки библиотеки или обработки сигналов проверьте реальный воркер координатора. Обычный прогон `dev` покрывает команды и пакеты основного PDP. Отдельный Compose собирает C-расширение и Go-библиотеку для одной и той же версии glibc.

```sh
docker compose -f greenplum/compose.yaml --profile sql up --build -d --wait
docker compose -f greenplum/compose.yaml --profile sql exec -T --user gpadmin gp6 /opt/gp-pdp/scripts/smoke.sh
```

Для проверки модели процессов сравните PID из `gp_pdp_pid()`, дерево `/proc` и карты памяти воркера, postmaster и активного backend. Несколько клиентских сессий должны одновременно получить свои ответы. После перезапуска воркера проверьте PID, положительное и отрицательное решения. Для скриптовой политики проверяйте SQLSTATE и диагностический текст. [SQL-прогон](../../greenplum/scripts/smoke.py) · [Интерфейс C](../../greenplum/native/gp_pdp_go.h) · [Руководство по подключению](../../greenplum/README.md)

Для изменения поведения при сигналах и паниках запускайте отдельный профиль. Он посылает сигналы после подтверждённого входа в Go, сохраняет контрольное SQL-соединение и сверяет новый PID и решения после рестарта. [Команды и ожидаемые результаты](../../greenplum/runtime-tests/README.md)

Для изменения флагов регистрации или пути завершения воркера используйте отдельный SHMEM-проект. Драйвер сверяет флаг текущего PID с записью самого воркера, выявляет переподключение по смене PID и проверяет судьбу незавершённой записи на сегментах. [Команды и ожидаемые результаты](../../greenplum/runtime-tests/shmem.md)

## История сверок с Apache Ranger

Далее перечислены процедуры и наблюдения исходных ревизий. Все команды и ожидаемые результаты, основанные на исполнении JavaScript, воспроизводятся на теге `js-execution-baseline`. [Проверенный срез и известные расхождения](javascript-baseline.md)

Тест `TestRhinoObjectSourceBoundariesHTTP` изолирует каждый вход, поэтому отказ в установке одного снимка сохраняет видимость остальных расхождений. Требуется запуск с `GP6_STRICT_ACCEPTANCE=1`. Для ссылки в отчёте используйте имя политики, статус HTTP и ожидаемый ID. [12 входов и их наблюдаемые результаты](../../testdata/greenplum/requestscripts/object-source-open/README.md)

Для свойств контекста запроса сравните записи `ctx.user` и `ctx.getUser()` на том же входе. Поля, доступные непосредственно в `RangerAccessRequest`, дополнительно проверяются через настоящий Java-контекст с заданными значениями. Публичный HTTP-профиль покрывает 330 запросов и восстановление кеша после 304. [Корпус и команда](../../testdata/greenplum/requestscripts/ctx-beans/README.md)

Для `binding-defaults`, `binding-rest` и `array-source` профиль `parity` сначала сравнивает сгенерированные запросы с эталонами. Затем он запускает авторизатор Apache с доступным источником политик, закрывает его и открывает новый экземпляр с дисковым кешем. После перезапуска источник возвращает только HTTP 304. В журнале должны быть обе фазы `RANGER_SCRIPT_CACHE` для 576, 27 и 100 запросов соответственно. [Реализация и проверка кеша](../../oracle/pdp/wire/FunctionSyntaxCacheHTTP.java)

При изменении сериализации Rhino-массивов запускайте HTTP-набор вместе с отдельным тестом числового форматирования. Проверяйте также контроль накопленного патча Goja. [Команды, исторический вход и неподдержанные аргументы](../../testdata/greenplum/requestscripts/array-source/README.md)

Для граничных чисел в `rangerRoles[].options` запускайте `TestRoleOptionNumberLimits` и `TestRoleOptionNumberAdminLifecycle`. В Java проверяется и реальный загрузчик, удерживающий номер последней принятой версии. [Команды и данные для воспроизведения](../../testdata/greenplum/userstore/role-option-numbers.md)

Для изменений декодирования ролей проверяйте оба источника (`EmbeddedResourcePolicySource` и `RangerAdminRESTClient`), восстановление кеша и повторный 304 без перезапуска. Зафиксируйте хеш роли и владельца общего email до и после `dedupStrings()`. Эталоны формирует Java из исходных байтов JSON, чтобы сохранить разные ключи UTF-16 и точное представление чисел. [Команды запуска и контрольные профили](../../testdata/greenplum/userstore/role-readers.md)

Все команды выполняются из каталога проекта с `compose.yaml`. Go/JDK на хосте не используются.

Парсер дат отдельно проверяется командой `docker compose run --rm dev go test ./internal/validityschedule`. Помимо трёх исходных Apache-наборов, в пакете проверяются переходы времени Нью-Йорка, обязательные разделители и разбор цифровых полей. Полный `parity` сверяет 15 публичных запросов по трём Greenplum-расписаниям с `RangerEmbeddedAuthorizer`, в том числе за миллисекунду до и после границ. [Политики](../../testdata/greenplum/embedded/schedule-dates.json) · [Запросы](../../testdata/greenplum/embedded/cases.json)

## Команды

При изменении `auditMode` запускайте `TestGreenplumAuditModes` в пакете `internal/authz`. В профиле `parity` класс `AuditModeOracle` сравнивает обе загрузки настоящего `RangerEmbeddedAuthorizer` с тем же эталоном. [Входы, проверяемые поля и команда](../../testdata/greenplum/audit/README.md#режим-аудита-сервиса)

При изменениях `authorizeMulti` запускайте `TestGreenplumBatchGrants`. В Java-профиле `GreenplumBatchGrants` строит все упорядоченные пары одиночных прав. В 116 дополнительных запросах все 27 прав идут в прямом или обратном порядке. Одна разрешённая либо одна запрещённая позиция проверяется последовательно по всей длине ответа. [Исходные права, случаи и команда](../../testdata/greenplum/batch-grants/README.md)

Для сравнения идентичности строк в нативном API запускайте `TestJavaStringReferenceIdentity`, `TestNativeRequestOwnership` и `TestGreenplumGlobalScriptBindings`. Исходный `DirectEvalOracle` восстанавливает запрос из JSON, а `GroupEnumerationOracle` собирает DTO программно. В тестах Go важно сохранить эту разницу. [Эталоны для трёх вариантов запроса](../../testdata/greenplum/requestscripts/string-identities/README.md)

Для конструктора `Function` запустите `docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v ./internal/policystore -run '^TestGreenplumFunctionLiterals$'`. В Java-профиле `DirectEvalOracle.greenplumFunctionLiterals` передаёт каждый запрос в `RangerEmbeddedAuthorizer` и сверяет решение, ID и версию политики. При пересмотре поддержки проверяйте контрольные случаи с обычной функцией и локальным параметром с именем `Function`. [26 политик](../../testdata/greenplum/requestscripts/function-literals.json)

При изменении локальных привязок `ctx` или пользовательского метода `equals` запустите `TestJavaStringReferenceIdentity` и HTTP-тест для `local-js-methods`. Эталоны Java получены отдельно для общего объекта строки, двух независимо созданных объектов и запросов после разбора JSON. [Данные и команды](../../testdata/greenplum/requestscripts/local-js-methods/README.md)

Для переполнения диапазона lookbehind выполните `TestWrappedLookbehindWindows` и `TestWrappedLookbehindWindowHTTP`. JUnit пересчитывает SHA-256 всех смещений, групп, подстановок и результатов Ranger RegEx для каждой из 61 строки шаблонов. В публичном тесте сравниваются 36 полных ответов в каждой фазе. [Входы Java](../../testdata/apache/requestprocessor/lookbehind_windows.json) · [Правила и HTTP-входы](../../testdata/greenplum/requestprocessor/lookbehind_windows/README.md)

Составную границу графемы проверяют `TestGraphemeOffsetsAndRangerResults`, `TestCompoundGraphemeBoundaries` и `TestGreenplumGraphemeBoundaryStateHTTP`. В Java-профиле `parity` метод `CompoundUTF16Oracle.compoundGraphemeBoundaries` заново получает хеши для 136 шаблонов на 642 входах. [Исходный корпус](../../testdata/apache/requestprocessor/grapheme_boundaries.json)

`TestGraphemeSubmatchState` проверяет четыре исправленных формы и расширенный корпус 129 × 582. Java-метод `CompoundUTF16Oracle.compoundGraphemeBoundaries` воспроизводит 75 078 наблюдений с границами захватов, заменами и результатом `RegEx.transform`, а также 400 контрольных входов. В `TestGreenplumGraphemeGroupsHTTP` сравните все 96 JSON-ответов до и после восстановления кеша. На имени `abab` четыре профиля должны дать `abmapped`, `amappedamapped`, `mappedmapped` и `mapped`. [Корпус JDK](../../testdata/apache/requestprocessor/grapheme_groups.json) · [Публичные профили](../../testdata/greenplum/requestprocessor/grapheme_groups/README.md)

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/requestprocessor ./internal/pdprest -run '^Test(GraphemeSubmatchState|GreenplumGraphemeGroupsHTTP)$'
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v ./internal/requestprocessor -run '^TestGraphemeNestedSubmatchLimits$'
```

Вторая команда проверяет сочетание повторения, вложенного захвата и границы графемы на `abcde`. Тест проходит также в обычном режиме. [Четыре публичных профиля](../../testdata/greenplum/requestprocessor/grapheme_loop_captures/README.md) Завершённые случаи на `baba`, `abaab` и `abcde` закреплены самостоятельными тестами. Для `abcde` два профиля сверяют 32 HTTP-ответа, для `abaab` четыре профиля сверяют 192 ответа. [Детерминированная группа](../../testdata/greenplum/requestprocessor/grapheme_deterministic_empty/README.md) · [Пустая итерация](../../testdata/greenplum/requestprocessor/grapheme_empty_loops/README.md)

Числовые и строковые ключи коллекций проверяйте через `TestGreenplumCollectionPolicies` и Java-класс `CollectionPoliciesOracle`. [Политики и команды](../../testdata/greenplum/requestscripts/group-key-origins.md)

Для изменений приоритета политики, исключений и `isDenyAllElse` запускайте `TestGreenplumPriorityExceptions`. В профиль `parity` входит повторный запуск на тех же 544 запросах через HTTP Ranger. [Поля и именованные примеры](../../testdata/greenplum/priority-exceptions/README.md)

При изменении загрузчика документов или фиксации версии движка запускайте `TestFourSnapshotLifecycle` и `FourSnapshotLifecycleOracle`. Этап S06 сочетает новую политику с отказом источника тегов, S08 восстанавливает кеш с четырьмя условными ответами. [Ожидания на каждом этапе](../../testdata/greenplum/four-snapshot-lifecycle/README.md)

Для приёмки Greenplum запускайте профиль Java `parity` и тесты Go с `GP6_STRICT_ACCEPTANCE=1`. В новом публичном корпусе ожидаемое решение записывает исходный Ranger. При проверке нового случая заведите читаемый ID и сохраните полный ответ на том же входе. [Критерий, команды и покрытие](../acceptance.md)

Для изменений Java Pattern запустите `TestSupplementaryLiteralsOnUnpairedInput`, `TestJavaCaseInsensitiveBackrefs` и `TestSupplementaryPrincipalMapping`. В профиле `parity` JUnit пересчитывает SHA-256 каждого ряда из 491 входа. Публичный Java HTTP-тест повторяет 36 исходных запросов по тому же снимку. Один такой пакетный запрос может одновременно разрешить одну базу и запретить другую. [Входы и команды](../../testdata/greenplum/requestprocessor/supplementary/README.md)

Изменения разбора дат в тегах проверяйте по 13 068 результатам `HistoricalTagDateOracle` и 50 публичным ответам для UTC и Asia/Kolkata. В общий `parity` входит сверка базовых смещений JDK для 594 имён часовых поясов. [Команды и исходные данные](../../testdata/greenplum/tag-dates/README.md)

Изменения строковых методов и поля `access.action` проверяйте на исходном JSON через `TestGreenplumWellFormedStrings` и `TestActionJSONRoundTrip`. В `parity` те же 107 тел запроса проходят через Jersey и штатный RangerEmbeddedAuthorizer. [Тестовые данные и команды](../../testdata/greenplum/requestscripts/well-formed/README.md)

Для `Math.f16round` сверяйте биты результата с `Float16Oracle`, а полный HTTP-ответ — с `EmbeddedHttpOracle`. Исходный Rhino учитывает знак нуля и особенности округления небольших чисел. [Тесты и команды](../../testdata/greenplum/requestscripts/math-f16round/README.md)

Для изменения сравнения имён ресурсов выполняйте `TestResourceTextAgainstCommonsLang` и `TestGreenplumResourceCaseMatching` в Docker. `ResourceTextOracle` вызывает Apache Commons Lang из закреплённого дистрибутива. Общий `parity` также запускает Jersey с этими 106 публичными запросами. [Формат входных данных и команды](../../testdata/greenplum/resource-paths/README.md)

`TestRangerBasePlugin.testBasePluginHive` запускается в общем Docker-прогоне с неизменёнными файлами Apache. В проекции Greenplum используются все четыре документа и настоящие `authorize` и `permissions`. [Команды и соответствие исходным ожиданиям](../../testdata/greenplum/base-plugin/README.md)

`PinnedZoneOracle.validityScheduleZoneOffsets` проверяет версию правил и допустимые имена поясов на оригинальном валидаторе Ranger. Отдельно проверяются явный `ZONEINFO`, два локальных пояса процесса и восстановление из кеша. [Команды и эталонные данные](../../testdata/greenplum/timezones/README.md)

В `verify-pdp` запускается исходный `MacroProcessorTest.testMacros` с девятью подстановками из Apache. Дополнительный набор `parity` сверяет 10 полных ответов Greenplum для штатного макроса `IS_IN_GROUP` на границах слова JDK. [Исходный JUnit](../../oracle/pdp/src/MacroProcessorTest.java) · [Политики](../../testdata/greenplum/embedded/macro-boundaries.json)

Переходы между тремя валидными схемами Greenplum проверяет `docker compose run --rm dev go test ./internal/authz -run TestValidTypedResourceTrees`. В общем Java-прогоне `ValidTypedTreeOracle` проверяет работу того же экземпляра Ranger и загрузку нового экземпляра из его кеша. [Определения и наблюдения](../../testdata/greenplum/embedded/valid-typed-trees.md)

Для масок и фильтров отдельный Docker-прогон выполняет пять исходных методов Ranger. Общий `parity` сравнивает также полный ответ, низкоуровневые данные маски и фильтра при четырёх состояниях снимка. Проверяются 12 ранее взятых представлений политик. [Команды и сценарий](../../testdata/greenplum/embedded/typed-results.md)

Короткие имена поясов JDK для JS-методов проверяет `docker compose run --rm dev go test ./internal/policyevaluator -run TestScriptTimeZone`. В `parity` четыре публичные Greenplum-политики проверяют `Before`, `After` и `Between` зимой и летом, со смещением и на соседних миллисекундах. [Политики](../../testdata/greenplum/embedded/script-time-zones.json)

В общем прогоне `-schedule-oracle` сравнивает окна по дню недели и месяца. Эталон включает 240 расписаний и 289 моментов с шагом в 15 минут на расписание. Шаг по календарным дням воспроизводит `GregorianCalendar.add(DAY_OF_MONTH)`; сложение часов и минут идёт по прошедшему времени. [Генератор Apache-наблюдений](../../oracle/condition/ScheduleCalendarOracle.java) · [Операция календаря OpenJDK 17](https://github.com/openjdk/jdk17u/blob/master/src/java.base/share/classes/java/util/GregorianCalendar.java)

Для методов времени скриптов `ScriptCalendarOracle` запускает оригинальные классы в четырёх отдельных JVM. Сверяются 432 строки границ интервала и 96 строк дат тегов, затем 48 полных HTTP-ответов в UTC и Нью-Йорке. `TestGreenplumScriptCalendarHTTP` повторяет каждый запрос до и после восстановления кеша. [Описание полей и команды](../../testdata/greenplum/requestscripts/date-calendar/README.md)

| Проверка | Команда |
|---|---|
| Все рабочие Go-тесты | `docker compose run --rm dev` |
| Узкий участок | `docker compose run --rm dev go test ./internal/authz ./internal/pdprest` |
| Статическая проверка | `docker compose run --rm dev go vet ./cmd/... ./internal/...` |
| Race | `docker compose run --rm dev sh -ec 'apk add --no-cache gcc musl-dev >/dev/null && go test -race ./cmd/... ./internal/...'` |
| Полный Java/Go pipeline | `docker compose --profile verification run --rm --build parity` |
| Одноразовый KDC | `docker compose --profile verification run --rm kerberos-test` |
| Ссылки нового комплекта | `docker compose run --rm dev go run ./docs/agents/tools/check_docs.go` |

На смонтированной рабочей папке использовать `go test ./cmd/... ./internal/...`. В `out/` могут находиться несовместимые отдельные Go-программы. Сборочный Dockerfile копирует необходимые каталоги и внутри своего чистого контекста использует собственный набор проверок.

Для отдельного настоящего Java-теста после сборки `parity`.

```sh
docker compose --profile verification run --rm --entrypoint sh parity -ec 'java -Duser.timezone=UTC -cp "/oracle/classes:/oracle/resources:/oracle/extra:/oracle/delta-resources:/oracle/lib/*:/oracle/jupiter.jar" org.junit.runner.JUnitCore org.apache.ranger.authz.embedded.CustomConditionsOptionOracle'
```

Тест сравнивает 234 результата реального embedded-авторизатора с закреплённым ожиданием. HTTP-слой отдельно проверяет [verify-pdp](../../oracle/pdp/verify-pdp). Полный `parity` запускает его автоматически.

## Устройство эталона

[oracle/Dockerfile](../../oracle/Dockerfile) берёт библиотеки официального образа Apache Ranger 2.9.0, проверяет хеши исходных тестов и собирает неизменённые release-классы и companion harness. [ranger-oracle](../../oracle/ranger-oracle) проверяет исходные fixtures, запускает PDP-проверки и общий [Oracle](../../oracle/Oracle.java).

Go [cmd/parity](../../cmd/parity/main.go) читает наблюдения и повторяет общие запросы. Есть самостоятельные сравнения тегов, ACL и embedded JSON. Дополнительные JUnit могут проверять свою матрицу непосредственно. Не складывайте эти независимые счётчики как число уникальных политик или полное доказательство совместимости.

Счётчик `decisions match` в `cmd/parity` учитывает отдельно ACCESS, DATAMASK и ROWFILTER. Счётчик embedded учитывает результаты прямого вызова API и ожидаемые исключения. В HTTP-корпусах отмечайте совпавший HTTP 500 как ответ об ошибке. Решения ALLOW и DENY считайте отдельно.

Повтор входа после restore или на held View подтверждает жизненный цикл и не увеличивает число различных входов. Общий helper `compareEmbeddedHTTP` вызывает Handler через httptest Recorder. Настоящие Go loopback HTTP-запросы создают тесты с `httptest.NewServer`. Java-ответы в этих корпусах получены через HTTP.

В verifier источников 315 пар сравниваются со свежей Java непосредственно. Ещё 112 свежих Java lifecycle-ответов сверяются с закреплёнными JSON. Независимый Go lifecycle-тест делает 112 HTTP-запросов по тем же JSON. При передаче готового JSON совпадают 304 ответа и остаются 11 диагностик для boolean. Строгая команда выводит ID каждого расхождения и завершается ошибкой. [Код сопоставления](../../oracle/experiments/http-string-identity/product-email/native.go) · [Go lifecycle](../../internal/policystore/email_lifecycle_test.go)

Происхождение данных.

- [upstream-fixtures.sha256](../../oracle/upstream-fixtures.sha256) — неизменённые Apache fixtures.
- [pdp/sources.sha256](../../oracle/pdp/sources.sha256) — исходные классы PDP.
- [pdp/jars.sha256](../../oracle/pdp/jars.sha256) — отдельные зависимости HTTP-эталона.
- [реестр Ranger](../RANGER-2.9.0-INVENTORY.tsv) — область ревизии и версии исходников.

## Воспроизводимый маршрут Java → Go → fixture → регрессия

Рабочий пример — `disable.custom.conditions`.

1. В реестре найти путь исходника `RangerPolicyEngineOptions.java`. В этом исходнике прочитать метод `configureForPlugin`. Далее проследить `RangerCustomConditionEvaluator` и путь через `RangerAuthzConfig`. Установить достижимость свойства и default `false`.
2. Запустить настоящий [CustomConditionsOptionOracle](../../oracle/condition/CustomConditionsOptionOracle.java). Он создаёт `RangerEmbeddedAuthorizer`, проверяет фактическую конфигурацию plugin, решения и настоящий `setPolicies(delta)`.
3. Общие входы и ожидания находятся в [plugin_options/custom_conditions](../../testdata/greenplum/plugin_options/custom_conditions). Матрица разделяет policy/item conditions, native condition, allow/deny/исключения, mask/filter, порядок, дельту и неиспользуемый custom class.
4. [Go-регрессия](../../internal/policystore/custom_conditions_test.go) читает те же файлы и сравнивает authorize, permissions и raw ACL. Отдельно проверяет cache, pinned View и невозможность установить локальный флаг из JSON политики.
5. [CLI-тест](../../cmd/check-access/custom_conditions_test.go) проверяет значение по умолчанию и флаг. Общий JUnit зарегистрирован в `Oracle.java`.

Таким же маршрутом добавлять новую наблюдаемую ветку. Присутствие Java-файла в inventory ещё не означает перенос его поведения.

## Что сравнивать

- Одинаковые `ServicePolicies`, `ServiceTags`, `RangerRoles`, `RangerUserStore`, настройки и момент времени.
- Тот же порядок запросов на свежем/уже использованном evaluator и те же стадии обновлений.
- Решение, определённость, аудит, policy ID/version с сохранением null, маску/фильтр и дополнительные сведения.
- На публичной границе — имена и присутствие JSON-полей, наборы/порядок там, где он наблюдаем, статус/MIME/ошибки и счётчики.
- Полный snapshot, delta, обновление отдельного компонента, сохранённый View и restart/cache.

Не выводить реальную авторизацию из HTTP-мока. [HttpProtocolOracle](../../oracle/pdp/wire/HttpProtocolOracle.java) использует фиксированный авторизатор для маршрутов и binding. [EmbeddedHttpOracle](../../oracle/pdp/wire/EmbeddedHttpOracle.java) использует настоящий движок для решений и corner cases.

## Допустимая нормализация

Порядок JSON-ключей обычно незначим. Для null, чисел и строковых представлений Java-объектов требуется сохранить семантику. Большие целые нельзя округлять через float64. Нельзя нормализовать регистр прав, ID политики или историю evaluator ради совпадения.

Для WADL нормализуются ephemeral loopback origin, XML-префиксы/пробелы и ранее оговорённые служебные Jersey `doc`. Только непрерывная группа sibling `resource` с разными явными `path` сравнивается без порядка. Методы, MIME, атрибуты, повторные path и остальные узлы остаются значимыми. Java и Go имеют отрицательные регрессии на недопустимую нормализацию.

Для неподдерживаемого случая закрепить конкретный вход, причину и отдельную диагностику. Фиксированные числа поддержанных и отклонённых в [RegEx-корпусе](../../testdata/apache/requestprocessor/README.md) не позволяют заменить всю реализацию на `unsupported`.

## Критерий приёмки изменения

Новая ветка принимается после реального Java-доказательства и Go-регрессии на одинаковом входе, проверки публичной достижимости и затронутых стадий обновления. Затем в [матрице](../GREENPLUM-6-COVERAGE.md) и [статусе](../status.md) указываются подтверждённые и открытые границы.

Критерий полного порта по матрице охватывает допустимые сочетания политик, контекстов и методов GP6, включая поведение во время изменений. Подтверждение отдельных классов или успешный HTTP smoke не подтверждает оставшиеся native/SQL точки и исполнение обязательств внешним расширением.

## Проверки прямого eval, загрузчиков и канонических классов

Для текущего Go PDP обращение к встроенному JavaScript `eval` требует явного отказа с ID политики и причиной. Стандартный Docker parity отдельно сверяет [профиль этого ограничения](../../testdata/greenplum/embedded/eval-profile.json) со свежими результатами Apache и с контрактом Go. Обычные разрешения и запреты из того же снимка сравниваются с Apache полностью. Числа прежних проверок исполнения `eval` ниже относятся к историческим версиям.

Следующие команды проверяют реальный путь принятия политики с direct `eval`, защиту исполнения и переключатели источников.

```sh
docker compose run --rm dev go test ./internal/policystore -run 'TestGreenplumLiteralEval|TestTagRetrieverSwitch' -count=1
docker compose run --rm dev go test ./internal/policyevaluator -run 'TestPolicyEvalBan|TestComputedEvalDenialIsLocalToRequest' -count=1
docker compose run --rm dev go test ./internal/refresher -run TestUserRetrieverSwitch -count=1
docker compose run --rm dev go test ./internal/requestprocessor -run 'TestCanonicalOracle|TestGeneratedJavaPatternCorpus' -count=1
```

Первичный результат DirectEvalOracle сохранён в протоколе дерева `83e522a`. Исторические корпуса используются для проверки исходного поведения Rhino. Для Go отдельно проверяется мотивированный отказ по встроенному `eval`, включая обращения внутри функций и `try/catch`. [Java-эталон](../../oracle/condition/DirectEvalOracle.java) · [Исторический протокол](../verification-83e522a.json) · [Профиль запрета](../../testdata/greenplum/embedded/eval-profile.json)

Происхождение канонических классов описано в [корпусе RegEx](../../testdata/apache/requestprocessor/README.md). Новое совпадение нужно сначала получить в оригинальном Java, затем переклассифицировать конкретный вектор и обновить актуальный счётчик. Исторические протоколы сохраняют результаты своих деревьев.

## Проверки пустых ролей и lookbehind

```sh
docker compose run --rm dev go test ./internal/policystore -run 'TestEmbeddedRoleBootstrap|TestGreenplumLookbehindPrincipals' -count=1
docker compose run --rm dev go test ./internal/refresher -run TestFirstRoleReplyNotModified -count=1
docker compose run --rm dev go test ./internal/requestprocessor -run 'TestJavaLookbehind|TestLookbehindRunnerOptIn|TestLookbehindUTF16SearchAndSubstitution|TestGeneratedJavaPatternCorpus' -count=1
```

Java-эталоны находятся в [RoleBootstrapOracle](../../oracle/deltas/RoleBootstrapOracle.java) и [LookbehindOracle](../../oracle/requestprocessor/LookbehindOracle.java). Для ролей сравнивать прямой grant, обычную запись роли, `isInRole`, его отрицание, макрос и раскрытие ACL. Отдельно моделировать холодный 304 и ошибки endpoint. Для lookbehind сохранять порядок mapper-правил, захваты после проигранных альтернатив, UTF-16 позиции, реальные ошибки JDK и результат остановки цепочки. Счётчики основного корпуса берутся из [его описания](../../testdata/apache/requestprocessor/README.md). Исторические протоколы других деревьев сохраняют свои числа.

## Проверки runtime eval

```sh
docker compose run --rm dev go test ./internal/policystore -run 'TestGreenplumLiteralEval|TestGreenplumRuntimeEval|TestRuntimeEvalGeneration' -count=1
```

Сопоставлять [runtime-eval](../../testdata/greenplum/requestscripts/runtime-eval.json), [runtime-lifecycle](../../testdata/greenplum/requestscripts/runtime-lifecycle.json) и [runtime-roles](../../testdata/greenplum/requestscripts/runtime-roles.json) через настоящий Java-authorizer. Проверять неисполненные ветки, попытку скрыть ошибку через `catch`, сохранение статического типа locals и pinned generation после смены политик/ролей. Ошибка выполнения должна оставлять рабочую версию Store неизменной.

## Проверки requestId, UTF-16 и первого назначения тегов

```sh
docker compose run --rm dev go test ./internal/pdprest -run 'TestGenuineEmbeddedHTTPRequestIDs|TestGreenplumNameMappingHTTP' -count=1
docker compose run --rm dev go test ./cmd/check-access -run TestGreenplumNameMappingCommand -count=1
docker compose run --rm dev go test ./internal/requestprocessor -run 'TestJavaSurrogateAtomsAndChains|TestGeneratedJavaPatternCorpus' -count=1
docker compose run --rm dev go test ./internal/policystore -run 'TestPoliciesBeforeTagAssignments|TestGreenplumRecoveredSurrogatePrincipals' -count=1
docker compose run --rm dev go test ./internal/refresher -run 'TestPublicUserStoreDedup/bootstrap' -count=1
docker compose run --rm dev go test ./internal/refresher -run TestExplicitTagAdminPolls -count=1
docker compose run --rm dev go test ./internal/policystore -run TestTagDownloadEffectiveProvider -count=1
```

Для opaque `requestId` сравнивать `String.chars()` Java с JSON-токеном Go до декодирования в обычную строку Go. Иначе одиночный суррогат и настоящий U+FFFD станут неразличимы. Побайтовую форму JSON записывать отдельно от равенства UTF-16. Для цепочки mapper сохранять промежуточные единицы и различать исправленный конечный результат, непарное конечное имя и следующий неподдержанный matcher. Для тегов проверять ресурсный и теговый enricher, пустой старт, последующее назначение, held View и cache restart.

Для UserStore выполнять оба метода [UserStoreDedupOracle](../../oracle/userstore/UserStoreDedupOracle.java). Подтверждать отдельно текущий документ и то, что Java реально записывает для следующего старта. Отсутствие атрибутов не подменяет ошибку null-карты. Исторические протоколы сохраняют результаты своих исходных деревьев.

В `TestExplicitTagAdminPolls` проверяйте отдельно ошибку загрузки, активные версии и решения. При первом ответе Admin 403 или 500 по тегам свежая политика v11 даёт четыре результата в каждом профиле. На `plain` и `held` ожидается ALLOW/101, на `unconfigured` и `published` — DENY/−1. При восстановлении кеша Go должен повторить все четыре результата. При следующем опросе с `lastKnownVersion=-1` ответ 200 с тегами v7 меняет `held` на DENY/203 и `published` на ALLOW/202. Без ресурсных политик проверяйте `ErrNotReady`. Полный пустой документ v8 снимает назначения, а ответ 304 сохраняет их. Отдельно проверяются ранее полученный экземпляр `View`, ошибка 404 на запрос тегов и удаление сервиса на стороне источника политик. [Java-эталон с RangerAdminTagRetriever](../../oracle/deltas/TagAdminRefreshOracle.java)

Отдельный эталон Java после сборки `parity` можно повторить следующей командой.

```sh
docker compose --profile verification run --rm --entrypoint sh parity -ec 'java -Duser.timezone=UTC -cp "/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/extra:/oracle/delta-resources:/oracle/lib/*:/oracle/jupiter.jar" org.junit.runner.JUnitCore org.apache.ranger.authz.embedded.TagAdminRefreshOracle'
```

Для собственных парных fixtures различайте определения сервиса стабильным `updateTime`. Статический кеш `RangerServiceDefHelper` использует имя и эту дату. На исходном дереве `06242b1` mixed JUnit со значениями `updateTime=null` дал NPE `leafResourceDef`. После добавления даты `2025-07-19` в два тестовых файла тот же прогон прошёл четыре теста. Дополнение закреплено деревом `556a474e7245e2304378b1b5ce5f87618b79cbb2`, исходники PDP не менялись. Штатный pipeline и отдельные JVM также прошли. При добавлении oracle фиксировать порядок запуска и проверять общий runner.

## Проверки identity, регистра и аргументов eval

```sh
docker compose run --rm dev go test ./internal/authz -run 'TestGreenplumPrincipalMapping|TestContinuedGreenplumPrincipal|TestNullableGroupScripts' -count=1
docker compose run --rm dev go test ./internal/pdprest -run TestNullGroupDoesNotRemoveDelegationCheck -count=1
docker compose run --rm dev go test ./internal/requestprocessor -run 'TestJDK17PrincipalCase|TestJDK17SigmaWordContexts' -count=1
docker compose run --rm dev go test ./internal/policystore -run 'TestGreenplumCasedPrincipals|TestGreenplumEvalArguments' -count=1
docker compose run --rm dev go test ./internal/policyevaluator -run TestPolicyScriptDeadlineAndFunctionGuard -count=1
docker compose run --rm dev go test ./internal/policystore -run 'TestGreenplumStaticConditionSyntax|TestStaticConditionAcrossDeltas' -count=1
docker compose run --rm dev go test ./internal/policyevaluator -run 'TestApacheRequestScriptValues|TestApacheValidityCondition|TestMalformedConditionStillInitializesRequestContext' -count=1
```

Для identity повторять преобразование в порядке реального публичного API. Проверять роли и группы вместе с именем, сохранять исходную identity между access в Multi и сравнивать полные ответы. Nullable groups проверять через JSON, чтобы настоящий null не стал пустой строкой до оценки.

Для [eval-arguments](../../testdata/greenplum/requestscripts/eval-arguments.json) настоящий [DirectEvalOracle.greenplumEvalArguments](../../oracle/condition/DirectEvalOracle.java) проверяет вычисление поздних аргументов, тип первого значения и исключения. Сравнивать в том числе побочные эффекты до входа в eval. Отдельные диагностики установки и выполнения не считать совпавшим решением. Три новых template-подстановки проверяет [RequestScriptOracle](../../oracle/condition/RequestScriptOracle.java).

При синтаксической ошибке отдельно проверяются внешний текст, подстановка `${{...}}` и сохранение `ctx.result`. В наборе syntax-lifecycle сравниваются маска и фильтр при обновлении, старый View и отклонение нового снимка с вызовом существующего метода `ctx.hashCode`, для которого отсутствует нативная реализация. Обычное необъявленное имя допускает обработку через `catch`. [Переходы при изменении условий](../../testdata/greenplum/requestscripts/syntax-lifecycle.json) · [Проверки ReferenceError](../../testdata/greenplum/embedded/absent-identifiers.json)

`DirectEvalOracle.greenplumMissingCtxMembers` сверяет 116 имён на `RangerRequestScriptEvaluator` из Java-рефлексии и перечисления Rhino, затем выполняет 28 политик через `RangerEmbeddedAuthorizer`. Команда `docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/policystore -run 'TestGreenplum(StaticConditionSyntax|MissingCtxMembers)$'` проверяет решения Go. Отсутствующее простое имя читается как `undefined`. Обычный вызов вычисляет аргументы, затем возбуждает перехватываемый `TypeError`. Предшествующий `ctx.setResult(true)` сохраняет силу при ошибке времени выполнения. При распознанной синтаксической ошибке скрипт пропускается целиком. В двух политиках разрешение возвращает второй элемент `policyItems`. Имена известных Java-членов, для которых нет нативной реализации, сохраняют диагностику. [Исходные скрипты](../../testdata/greenplum/requestscripts/ctx-missing.json)

Для Apache resolver записывать исходное ожидание и фактический ответ закреплённого Rhino отдельно. Четыре различия `""`/`undefined` в исходных 45 входах не являются ошибками Go. Корректность Go проверяется по всем 45 реальным ответам, а statement completion — отдельными 40 исходами. Явные две диагностики не считать совпавшими строками.

Для nullable scripts повторять все 196 исходов через `TestNullableGroupScripts` и `PrincipalMappingOracle.nullableGroupScripts`. Ошибка раннего JSON-prelude, пойманный JavaException и обычный DENY сравниваются отдельно. Диагностические эксперименты HashSet в `out/` не входят в число репозиторных регрессий.

В `parity` эти 196 ответов проверяются в отдельной JVM с `-XX:-OmitStackTraceInFastThrow`. На эталонной HotSpot 17.0.21+9 после прогрева стандартной сортировки `[null, ""]` подробное сообщение исчезло у 54 752 из 60 000 исключений в диагностическом прогоне, и неизменённый сценарий Ranger `edge9` вернул DENY. С выключенной оптимизацией все 60 000 сообщений содержали подробности и исходные 196 проверок прошли. Момент перехода зависит от JIT. [Запуск отдельной JVM](../../oracle/ranger-oracle) · [Влияние на условие](https://github.com/mmarti42/port/blob/89948675feb891abf72562917f5170c89583d411/docs/users/policies.md#null-группа-в-скриптовом-условии)

## Реестр исходных Java-тестов Ranger

### Модель сервиса, теги и обновление политик

В Docker запускаются четыре исходных класса Ranger 2.9.0. JUnit 4 выполняет 9 методов `TestRangerServiceDefHelper`, 7 методов `ServiceDefUtilTest` и 9 методов `TestServiceTags`. JUnit Jupiter выполняет 13 методов `TestPolicyRefresher`. Перед запуском проверяются SHA-256 четырёх исходников и трёх файлов Apache. [Сценарий запуска](../../oracle/stock-model/verify) · [Входы и сопоставимые результаты](../../testdata/apache/stock-model/README.md)

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity /oracle/stock-model/verify
docker compose run --rm dev go test -count=1 ./internal/policystore ./internal/refresher -run TestStock
```

Общий набор `parity` также запускает эти классы. Go сравнивает с Java семь шаблонов имени ресурса, четыре раздела словаря прав с порядком implied grants, назначения тегов четырём ресурсам и версию активной политики после каждого из шести опросов. При недоступном Admin на перезапуске оба PDP публикуют версию 5. Java сначала запрашивает изменения с версии −1, а Go читает сохранённую версию 5 до запроса. Java отдельно проверяет граф и кеш иерархий, создание обработчика UserStore, идентификаторы дубликатов и синхронизацию потоков. [Проверка модели в Go](../../internal/policystore/stock_model_test.go) · [Проверка обновлений в Go](../../internal/refresher/stock_refresher_test.go)

### Пути и группировка прав

При изменениях в `internal/policyevaluator/resource_pattern.go` сравните решения для каждого права отдельно от общего ответа. В HTTP-входах одно право может получить ALLOW и ID совпавшей политики, пока другое приводит к общему DENY. Проверка wildcard подаёт входы в фиксированном порядке и сравнивает SHA-256 последовательности ответов Java и Go. Для нового интересующего пути добавьте также публичный HTTP-пример с соответствующим `serviceDef`, чтобы проверить выбор политики, действие и восстановление кеша.

Шесть оригинальных методов Apache из `TestPathResourceTrie`, `TestPolicyEngineComparison`, `TestRangerAuthContext` и `TestCacheMap` запускаются с десятью неизменёнными Apache fixtures. Наблюдаемые поля публичного Greenplum API сопоставляются отдельно на 66 запросах. Go повторяет их после установки и восстановления кеша. Третий корпус напрямую сверяет семантику wildcard с Commons IO из образа Ranger на 39 270 комбинациях шаблона, строки и настройки регистра. [Команды и границы](../../testdata/greenplum/resource-paths/README.md)

### Инвентаризация и предыдущие проверки

[Машинный реестр](ranger-tests.json) перечисляет классы, методы, SHA-256 исходников и команды для всех 72 Java-файлов из [перечня тестов](../RANGER-2.9.0-INVENTORY.tsv). В 67 классах объявлено 424 метода с аннотацией `@Test`. Ещё пять файлов содержат вспомогательный код. Один метод может проверять несколько вариантов входных данных.

Для выбора следующего теста используйте [актуальную карту методов](ranger-tests-review.json). Поля `baselineExecutedMethods` и `nextCandidatePriority` в прежнем реестре сохраняют результаты старого среза. В частности, `review-by-method` стояло у 49 классов, включая пять файлов без тестовых методов.

На 30 ноября 2026 года 264 метода зарегистрированы с ожиданием успешного завершения и один запускается с проверяемым расхождением. Ещё 156 методов относятся к другим публичным путям или внутренним API Java, два проверяют конфигурацию исполнения JavaScript и один отключён в Apache. Сумма охватывает все 424 объявления в этом реестре. Приёмку решений Greenplum по реальным входам описывает [профиль приёмки](../acceptance.md).

Команды для проверки целостности карты и выгрузки списка методов в TSV выполняются из корня репозитория. Параметр `-upstream /путь/к/apache-ranger` дополнительно сверяет SHA-256 всех 72 файлов с точным релизом.

```sh
docker compose run --rm dev go run ./docs/agents/ranger-tests-check
docker compose run --rm dev go run ./docs/agents/ranger-tests-check -list
```

| Статус метода | Интерпретация при приёмке |
| --- | --- |
| `java-registered` | Метод исходного релиза вызывается нашим Java-стендом. Результат конкретного прогона и совпадение с Go требуют собственных свидетельств. |
| `java-known-disagreement` | Стенд запускает исходный JUnit resolver. Из 45 ожиданий четыре расходятся с Rhino. Стенд отдельно сверяет все 45 наблюдений и проверяет ожидаемый отказ JUnit. |
| `outside` | Метод проверяет другой публичный контракт, например редактирование политик в Ranger Admin, модель S3 или объект Java. Основание указано для каждой группы. |
| `profile-disabled-js` | Две исходные проверки Java class filter относятся к исполнению JavaScript. В профиле Greenplum ожидается отказ при обнаружении скрипта. |
| `upstream-ignored` | Apache пометил `testVisibilityOfPolicyEngine` аннотацией `@Ignore`. В Go `TestExistingReadersObserveRevocation` проверяет десять уже работающих читателей. После смены политики каждый получает DENY через `Store.Evaluate` и вновь запрошенный `View`. Ранее захваченный `View` сохраняет исходный ALLOW. [Тест публикации поколения](../../internal/policystore/store_test.go) |

У `TestInlinePolicyEvaluator` один метод, `testOzoneInlinePolicies`. Gson заполняет внутренний `RangerAccessRequestImpl` напрямую. При оценке Ranger читает его отдельное поле `getInlinePolicy()`. Адаптер Embedded создаёт новый запрос из пользователя, имени ресурса и прав, а `additionalInfo` записывает в карту контекста. Адаптер не вызывает `setInlinePolicy`. Поэтому на текущем публичном пути Greenplum этот метод лежит за границей приёмки. [Исходный тест Ozone](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyevaluator/TestInlinePolicyEvaluator.java) · [Чтение поля в движке](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/policyengine/RangerPolicyEngineImpl.java#L1161-L1171) · [Преобразование публичного запроса](../../oracle/embedded/RangerAuthzPlugin.java)

Именованные источники включены двумя классами Apache по пять методов. Проверки охватывают префиксы сервиса и приложения, поиск с отключённым app ID и отсутствие файлов. В TLS-классе пять оригинальных методов. Четыре исхода проверки имени отдельно проверяются загрузкой политики в Go через локальный HTTPS-сервер, включая одноуровневый wildcard. Пятый метод вызывает Java-метод с `null, null`. [Источники снимков](../../oracle/policy-source/verify) · [Java TLS](../../oracle/admin-tls/verify) · [Go TLS](../../internal/adminclient/transport_test.go)

Три исходных метода `TestRangerRESTClientDeadlock` проверяют повторы после 503, остановку во время повторов и прерывание при нескольких URL. Два метода `TestRangerRESTClient` инициализируют Hive-плагин с общей настройкой адреса Ranger. Go проверяет пустой и допустимый URL в `TestNewValidationAndDefaults`. Отдельный Java-тест и регрессии Go проверяют переключение сервера и остановку запроса к API загрузки снимков. [Java](../../oracle/admin-retry/verify) · [Go, URL](../../internal/adminclient/client_test.go) · [Go, переключение](../../internal/adminclient/failover_test.go)

Восемь оригинальных методов `TestRemoteAuthorizer` запускаются с опубликованным Maven-артефактом `org.apache.ranger:authz-remote:2.9.0`. Пять методов используют тестовый HTTP-сервер Apache, ещё три проверяют ошибочную конфигурацию клиента. Дополнительный стенд запускает настоящий Go PDP на loopback HTTPS и обращается к нему тем же Java-клиентом. Он проверяет ALLOW с ID и версией политики по доверенному заголовку, PARTIAL для пакета SELECT/INSERT, ACL пользователя, авторизацию с подписанным JWT из файла и отказ в делегировании с HTTP 403 и именем вызывающего. Сертификат и ключ создаются на один прогон. [Сценарий и команды JUnit](../../oracle/remote-client/verify) · [Проверки HTTP-ответов](../../oracle/remote-client/GoRemoteClient.java)

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity /oracle/remote-client/verify
```

Первое расширение стенда после среза `bae9b38` добавило 11 неизменённых классов Apache. Их 35 методов проверяют ACL, зоны безопасности, условия, интервалы времени и сопоставление ресурсов. Исходный реестр сохраняет применимость к Greenplum, пути в Go и состояние методов на момент первого расширения.

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity -ec 'verify-pdp'
```

Штатный Docker parity включает все 12 ресурсов Apache `Test-ACL-Provider-DataMask`. Java читает исходный файл, переводит квалифицированные имена прав в `greenplum:*` и сохраняет точный вход для Go. Сравниваются полный `RangerResourceACLs` и публичный ответ `/permissions`. Ещё 66 публичных запросов проверяют 22 скрипта на трёх ресурсах для доступа, маски и фильтра строк. Результаты включают ID и версию выбранной политики и текст обязательства. [Исходные ACL](../../testdata/apache/policyengine/test_aclprovider_mask_filter.json) · [Политики с отсутствующими именами](../../testdata/greenplum/embedded/absent-identifiers.json)

```sh
docker compose run --rm dev go test -count=1 ./internal/policystore -run TestOrdinaryMissingReference
docker compose --profile verification run --rm --build parity
```

## Аудит

При изменении тегов запускайте `TestGreenplumTagAudit`. Два профиля `AuditTagsOracle` в стандартном Docker-прогоне `parity` проверяют порядок ключей, числовые параметры и тип назначения тега после загрузки и восстановления данных. [Снимок, эталоны и команды](../../testdata/greenplum/audit/README.md)

`TestAuditClusterNames` проверяет имя кластера в файле Go PDP через реальный HTTP-запрос. Для тех же 40 комбинаций `AuditUTF16Oracle` проверяет событие Ranger Embedded, JSON от `MiscUtil` и файл `FileAuditDestination` в JDK 17. [Конфигурации и запросы](../../testdata/greenplum/audit/cluster-names.json)

```sh
docker compose run --rm dev go test -count=1 ./internal/audit ./internal/pdprest ./cmd/ranger-pdp -run 'Test.*Audit'
docker compose --profile verification run --rm --build --entrypoint verify-pdp parity
```

`AuditUTF16Oracle` сравнивает девять полных ответов Ranger и кодовые единицы имени пользователя в событии, JSON-строке, файле и stdout. Ожидания лежат в `testdata/greenplum/audit/utf16-events.json`. При изменении доставки сохраните контроль для настоящих U+FFFD, знака вопроса и непарной UTF-16 единицы. `TestAuditFilePreservesDecisionReason` отдельно проверяет причину отказа Go, источник решения и обычное разрешение. [Состав наблюдений по Ranger](../../testdata/greenplum/audit/verification.json)

## Имена UTF-16 и Bindings в скриптах

Для изменений проверки аргументов Java `String.equals(Object)` воспроизведите 136 политик с прямым getter, локальной и глобальной переменной. Новый набор содержит контроль вычисления аргумента один раз, контроль побочных эффектов `toString` и результаты для отсутствующего ключа. `ContextAttributeCorpus verify` вновь вызывает Java REST, а `TestHostStringEqualsHTTP` проверяет Go после установки и восстановления. [Команды, входы и происхождение](../../testdata/greenplum/requestscripts/host-string-equals/README.md)

Из корня проекта следующие команды воспроизводят основной корпус Ranger RegEx, HTTP-ответы по одним и тем же политикам, подстановки и JSR-223.

```sh
docker compose run --rm dev go test ./internal/requestprocessor -run TestGeneratedJavaPatternCorpus -count=1
docker compose run --rm dev go test ./internal/pdprest -run 'TestGreenplum(UTF16PrincipalHTTP|ScriptPrincipalUnits)' -count=1
docker compose run --rm dev go test ./internal/policyevaluator -run 'Test(ScriptPrincipalTemplateUnits|ScriptJSONPreservesUTF16|RangerScriptBindings|DefaultGojaBindings)' -count=1
docker compose run --rm dev go test ./internal/policystore -run TestGreenplumGlobalScriptBindings -count=1
docker compose --profile verification run --build --rm parity
```

В `EmbeddedHttpOracle` запросы идут через настоящий Jersey и RangerEmbeddedAuthorizer. У 265 запросов с именами субъектов и 156 запросов со скриптами сравниваются HTTP-статус, тип и полное содержимое JSON. Go повторяет каждый запрос после установки и ещё раз после восстановления кеша. У 42 подстановок Java-эталон проверяет кодовые единицы результата до UTF-8-сериализации. Для JSR-223 сохранены 170 значений в 134 последовательностях. В публичном корпусе 49 решений из 50 совпали. При неизвестной идентичности двух Java-строк отдельный тест требует ошибку Go. [HTTP-эталон](../../oracle/pdp/wire/EmbeddedHttpOracle.java) · [Эталон подстановок](../../oracle/pdp/wire/PrincipalTemplateOracle.java) · [Эталон Bindings](../../oracle/condition/ScriptBindingsOracle.java)

Для обращения к встроенному `eval` в применимой политике Go должен вернуть мотивированный DENY. Результаты Rhino сохраняются как независимая точка сравнения. Покрытие аудита проверяется отдельно. [Текущие границы](https://github.com/mmarti42/port/blob/89948675feb891abf72562917f5170c89583d411/docs/users/policies.md#запрет-javascript-eval)

### Короткая форма функций Rhino и идентичность строк

Для перечисления свойств запустите `docker compose run --rm dev go test -count=1 ./internal/policystore -run 'TestGreenplumLegacySyntax|TestGreenplumForEachControls'`. Сравниваются результаты по обычным JS-объектам, отдельные отказы по `eval` и диагностики при передаче Java-объекта из `ctx`. [Входы, эталон Rhino и происхождение версии](../../testdata/greenplum/requestscripts/foreach-controls.md)

Для перечисления строк и ролей запустите `docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/policystore -run '^TestGreenplum(StringRoleEnumeration|GroupHostControls)$'`. Ожидаются 154 совпавших решения в первом наборе и 33 во втором. Java-эталон `DirectEvalOracle.greenplumStringRoleEnumeration` читает те же политики и снимок ролей. Пользователь `alice` входит в роль `reader_role`, у `bob` множество ролей пусто. [Политики](../../testdata/greenplum/requestscripts/string-role-enumeration.json) · [Java-эталон](../../oracle/condition/DirectEvalOracle.java)

Для локальных контейнеров запустите `docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/policystore -run '^TestGreenplum(LocalStringCounts|ForEachControls)$'` и `docker compose run --rm dev go test ./internal/scriptcheck ./internal/policyevaluator -run '^TestCounted'`. Java-эталон `DirectEvalOracle.greenplumLocalStringCounts` проверяет 44 решения. На входе Go отличает замкнутое условие от фрагментов шаблона, которые могут делить глобальные переменные. Проверка допускает локальный объект только как источник счётного цикла. Действительный получатель `Object.create` и происхождение строкового прототипа дополнительно проверяются во время запроса. [Политики](../../testdata/greenplum/requestscripts/local-string-counts.json) · [Проверка использования локальных переменных](../../internal/scriptcheck/counted_strings.go)

Команда `docker compose run --rm dev go test -count=1 ./internal/policystore -run 'TestJavaStringReferenceIdentity|TestGreenplumLegacySyntax'` проверяет оба набора. Общий parity запускает `StringsIdentityOracle` для трёх способов построения Java-запроса и настоящий HTTP для тех же 32 скриптов. `DirectEvalOracle.greenplumLegacySyntax` отдельно проверяет 57 политик с короткими функциями и циклами, включая два обращения к запрещённому в Go встроенному `eval`. [Сравнение Java-строк](../../testdata/greenplum/requestscripts/string-identities/README.md) · [Профиль синтаксиса](../../testdata/greenplum/requestscripts/legacy-loops.md)

Для сохранённых Java-строк есть отдельные проверки собственных слотов локальных массивов и объектов. Сопоставляются 144 HTTP-ответа, включая отдельные или повторные чтения одного поля, равные строки из разных источников, `null`, числовые и логические токены. Программные варианты `shared` и `distinct` проверяет исходный `StringsIdentityOracle`. Передача Java-объектов в функции и мутация контейнеров сохраняют диагностику. [Поддерживаемая форма и команды](../../testdata/greenplum/requestscripts/retained-string-slots/README.md)

### Атрибуты и неявный RangerUserStoreEnricher

В Docker `ImplicitUserStoreOracle` проверяет настоящий Java authorizer на 17 профилях. Для 29 состояний в каждом сравниваются четыре решения, версия политик и наличие объявления в кешированной схеме. Отдельно проверяются 37 входов обнаружения ссылок на атрибуты. В частности, после первой ссылки в дельте прежний обработчик остаётся активным до перестроения репозитория. Для воспроизведения выполните `docker compose run --rm dev go test ./internal/policystore -run TestImplicit -count=1`, затем общий Docker parity. [Конфигурации, эталон и классы Apache](../../testdata/greenplum/plugin_options/implicit_users/README.md)

## Происхождение user/action по HTTP

Команда `docker compose -f oracle/experiments/http-string-identity/compose.yaml run --rm --build verifier` заново выполняет 621 запрос к реальному Ranger HTTP и Go HTTP, восемь дополнительных DTO-проверок и 102 native-контроля неизвестной ссылки. Сравниваются полные публичные JSON-ответы. Отдельный исходный RegEx проверяет 315056 allocation-наблюдений и 300 focused входов. [Входы, версия Jackson и границы](../../oracle/experiments/http-string-identity/README.md)

Происхождение фиксируется до normalizeWire и закрыто для JSON. При переносе нового декодера проверяйте String, Boolean, number, пустую строку, escape, null и отсутствие поля. Успешная RegEx-замена с прежним текстом создаёт новую Java-ссылку. Отсутствие совпадения сохраняет её. PreparedAccess.Next переносит effective user между permissions, новый access в authorizeMulti берёт исходный user. Игнорируемые access/accesses не участвуют в происхождении связанного DTO. При отсутствующем user HTTP principal не подставляется.

Равный текст из общего native-входа и материализованного MultiSource не доказывает ссылочную идентичность. Admin и JSON-кэш Admin/Embedded получают закрытые метаданные декодера, включая inner key order и выбор первой ссылки при dedup. Новый [полный verifier Admin/cache](../../oracle/experiments/http-string-identity/product-email/README.md) повторяет 621+8 исходных HTTP, 315 профилей источников, 112 lifecycle и 108 model/cache наблюдений. Регрессии `TestStringOriginsCannotBeSuppliedByJSON`, `TestHTTPIdentityUsesBoundDTOOnly` и `TestEmailStringOriginFollowsAcceptedGeneration` защищают эти границы. JVM и новые возможности скрипта не добавляются.

### Порядок источников MultiSource и выбор владельца email

Штатный refresher передаёт `Environment.OptionOrder` из исходного JSON. При вызове внутреннего `userstoreretriever.New` напрямую сохраните порядок опций из декодера. Если передать только Go map, реализация сортирует оставшиеся имена и обходит их корзины. При коллизии названий источников это не доказывает, какой источник последним записал атрибут в Java. Отдельной диагностики у этого низкоуровневого вызова нет.

Для исходного файла проверяйте порядок `GetFromDataFile`, порядок опубликованной карты, email lookup и ответ публичного PDP. Начальную ёмкость для первого непустого `putAll` вычисляет `java.util.HashMap.putMapEntries` с округлением Java `float`. `TestFirstPutAllCapacity` проверяет пограничные размеры без создания пользователей или таблиц этих размеров. [Файлы, восстановление и HTTP-проверка](../../testdata/greenplum/file-user-order/README.md)

Java и Go читают [общую таблицу из 22 размеров](../../testdata/greenplum/userstore/file-bulk-capacity.tsv). В отдельном тестовом процессе JDK исходная карта сообщает заданный размер и возвращает пустое множество записей. После `putAll` проверяются порог и отсутствие выделенной таблицы. Эту часть общего профиля можно запустить отдельно:

```sh
docker compose --profile verification run --rm --build --entrypoint java parity --add-opens java.base/java.util=ALL-UNNAMED -cp /oracle/classes org.apache.ranger.plugin.policyengine.BulkCapacityOracle /fixtures/userstore/file-bulk-capacity.tsv
```

Для проверки ролевого источника выполните `docker compose run --rm dev go test -count=1 -run TestRoleMemberSourceOrder ./internal/userstoreretriever`. Набор содержит 100 снимков ролей. Java читает каждый снимок через Gson (`EmbeddedResourcePolicySource`) и через `JsonUtilsV2` (`RangerAdminRESTClient`). Сравниваются порядок пользователей и владелец повторяющегося email при обоих значениях дедупликации, до и после чтения кеша. Эталонный JUnit входит в общий профиль `parity`. [Генератор и проверка](../../oracle/userstore/RoleOrderOracle.java)

Если MultiSource сам прочитал роли, порядок восстанавливается для использованного декодера. EmbeddedResourcePolicySource и RangerAdminRESTClient могут выбрать разных владельцев одного email при одинаковом JSON. У каждого ролевого источника своя версия загруженных ролей. Проверьте старт с версии -1, повторный 200, тёплый 304 и перезапуск при недоступном источнике. Если порядок объектов ролей установить невозможно, остаётся проверка списка членов и отдельных корзин итоговой карты. При неразрешимой коллизии или сложном слиянии атрибутов исходный порядок остаётся неизвестным. [Эталонные запросы и условия восстановления](../../testdata/greenplum/userstore/role-readers.md)

## Скрипты запроса и экземпляры тегов

JUnit Vintage запускает шесть методов `RangerRequestScriptEvaluatorTest` из Ranger 2.9.0. В проект включены их исходные тела и используемые ими вспомогательные методы. Проверяются атрибуты запроса, отсутствующие значения, операции с коллекциями, время, несколько экземпляров одного типа тега и множество типов. Отдельно прогоняются 279 выражений из первых четырёх наборов. [Состав выборки и сверка с выпуском Apache](../../oracle/request-scripts/README.md)

Для 20 запросов `select` Java назначает теги через `RangerTagEnricher` и вычисляет право через `RangerPolicyEngine`. Go загружает тот же снимок и назначения в `policystore.Store`. Сравниваются разрешение, определённость, аудит, идентификатор и версия политики. Среди входов есть два одинаковых значения, пустые назначения, отсутствующий атрибут и две строки, для которых порядки UTF-8 и UTF-16 различаются. [Политика, назначения и запросы](../../testdata/greenplum/greenplum_tag_scripts.json)

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity /oracle/request-scripts/verify
docker compose --profile verification run --rm --build parity
```
