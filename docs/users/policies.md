# Политики и результат

## Режим аудита сервиса

В снимке политик поле `auditMode` задаёт исходное решение о записи события. При точном значении `audit-all` Ranger включает аудит, при `audit-none` выключает. Для остальных строк, пустого поля и `null` действует обычная обработка `isAuditEnabled` в политиках. Например, `AUDIT-ALL` и `audit-none ` с пробелом в конце используют обычный режим. Исключения аудита и настроенные фильтры учитываются отдельно. [Примеры запросов и событий](../../testdata/greenplum/audit/README.md#режим-аудита-сервиса)

## Регистр имени ресурса

При `ignoreCase=true` политика на `report-Σ` охватывает имена баз `report-σ` и `report-ς`. Это правило действует и для префиксов, суффиксов и рекурсивных путей. Сравнение использует правила Java для Unicode. Например, один символ `ß` и два символа `ss` различаются. Параметры `ignoreCase` и `quotedCaseSensitive` задаются в `matcherOptions` соответствующего ресурса сервиса. [Примеры политик и полные HTTP-ответы](../../testdata/greenplum/resource-paths/README.md)

## Границы расписания

Поставляемые образы используют базу часовых поясов IANA 2026e, как и эталонная JVM 17.0.21+9. Если ваш Ranger использует другую версию, это может изменить решение на границе окна. Для переопределения региональных правил используется `ZONEINFO`. Локальный часовой пояс самостоятельно запущенного процесса задают ОС и `TZ`. [Как узнать версию и задать свои данные](../../internal/tzdb/README.md)

В `validitySchedules` записи `2027/2/3 4:5:6` и `2027/02/03 04:05:06` обозначают одну секунду. Начало и конец входят в интервал. При окончании в `04:05:08` запрос в `04:05:08.000` проходит условие расписания, а в `04:05:08.001` уже выходит за него. Для долей секунды в самом расписании Ranger читает только целые секунды. Часовой пояс указывайте в поле `timeZone`. [Примеры трёх расписаний](../../testdata/greenplum/embedded/schedule-dates.json)

## Что загружается

В политике маскирования Greenplum форма поля `dataMaskInfo` влияет на выбор маски. Если старшая совпавшая политика содержит пустой объект `{}` или опускает поле, Ranger оставляет результат без маски. При явном `null` следующая политика может задать маску. Кеш Ranger опускает `null` при записи, поэтому после восстановления та же политика может дать другой результат. Go воспроизводит обе стадии. [Политики и пример ответа после восстановления](../../testdata/greenplum/embedded/typed-results.md)

`ServicePolicies` содержит имя сервиса, `serviceDef`, ресурсные политики, при необходимости `tagPolicies` и `securityZones`. Файл должен быть полной выгрузкой. Дельты устанавливает механизм обновления относительно известной версии. Имя `serviceName` должно совпадать с `-service`, тип сервиса — `greenplum`.

Дерево ресурсов и словарь прав берутся из `serviceDef`. В тестовом [greenplum_access.json](../../testdata/greenplum/greenplum_access.json) дерево — `database → schema → table`, права — `select` и `insert`. Одинаковая таблица в разных базах является разными ресурсами.

Запись доступа из этой модели имеет следующий вид.

```json
{
  "id":101,"version":7,"name":"alice-orders",
  "resources":{
    "database":{"values":["analytics"]},
    "schema":{"values":["public"]},
    "table":{"values":["orders"]}
  },
  "policyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}]}],
  "denyPolicyItems":[{"users":["alice"],"accesses":[{"type":"insert","isAllowed":true}]}]
}
```

Для загрузки используется полный `ServicePolicies` с определением сервиса и этой политикой. Полный файл примера также включает группу, владельца и расписание.

## Как читать решения

| Запрос из примера | Итог | Почему |
|---|---|---|
| `alice`, `select`, `analytics.public.orders` | ALLOW, политика 101/7 | Совпали ресурс, пользователь и разрешённое право |
| `alice`, `insert`, тот же ресурс | DENY, политика 101/7 | Совпала запрещающая запись |
| `alice`, `select`, `archive.public.orders` | DENY, ID −1 | Та же строка таблицы не совпала с базой политики |
| `bob`, `select`, `analytics.public.orders` | DENY | Совпадение ресурса само по себе не даёт права пользователю |

В нативном CLI итог обозначают `isAccessDetermined` и `isAllowed`. При `-fallback-supported` HTTP-сервер может вернуть `NOT_DETERMINED`, если непустой репозиторий не решил доступ. Клиент определяет дальнейшее поведение для такого результата. ID −1 означает, что разрешающая/запрещающая политика не выбрана.

В HTTP ответ содержит результат по каждому праву и общий итог. Один `DENY` среди прав делает общий результат `DENY`. У `/authorizeMulti` разные итоги отдельных доступов дают `PARTIAL`. Все части запроса используют одну принятую версию состояния.

## Роли, группы, владелец, теги и зоны

- Роли приходят отдельным `RangerRoles`. Учитываются группы, вложенные роли и `public`. До первого документа членство пустое. Прямые разрешения пользователям продолжают действовать.
- `-use-ranger-groups` добавляет группы из user store, `-use-only-ranger-groups` заменяет ими входные группы. Без этих флагов нативное приложение передаёт группы само. HTTP требует делегирования для присланных групп.
- Атрибут `OWNER` ресурса участвует в политике `{OWNER}`. В HTTP присланные атрибуты ресурса требуют делегирования.
- Назначения тегов — отдельный `ServiceTags`. Сами теговые политики находятся в `ServicePolicies.tagPolicies`. У тегов есть способ сопоставления ресурса и периоды действия.
- Зона выбирает собственный ресурсный репозиторий и связанные теговые политики. Она не определяется одним совпадением строки имени таблицы.

Детальные сочетания приоритетов и исключений проверяются [матрицей](../GREENPLUM-6-COVERAGE.md). Готовые входы включают [теги](../../testdata/greenplum/greenplum_tags.json), [зоны](../../testdata/greenplum/zones/greenplum_zones.json) и [ACL](../../testdata/greenplum/acl/greenplum_permissions.json).

### Шаблоны имён ресурсов

При включённом `wildCard` знак `?` в имени ресурса занимает одну кодовую единицу UTF-16. Например, в имени базы `g😀x` символ между `g` и `x` занимает две единицы. Следующие результаты получены по праву `select` как в Ranger, так и в Go.

| Шаблон базы в политике | Имя базы в запросе | Решение по `select` |
|---|---|---|
| `g?x` | `gzx` | ALLOW, политика 47001/1 |
| `g?x` | `g😀x` | DENY |
| `h??x` | `h😀x` | ALLOW, политика 47002/2 |
| `p*?q` | `pQq` | ALLOW, политика 47003/3 |
| `p*?q` | `pQQq` | DENY |

Два последних результата показывают поведение соседних `*?` в Apache Commons IO. При проверке нескольких прав общий результат `/authorize` может быть DENY, даже когда `select` разрешён. Решение для этого права находится в `permissions.select.access`. У дополнительных ресурсов пути `RangerPathResourceMatcher` использует разделитель из определения сервиса. При `wildCard=false` звёздочка в имени рассматривается буквально. [Снимок, полные запросы и ответы](../../testdata/greenplum/resource-paths/README.md)

### Запуск без документа ролей

В [полном примере](../../testdata/greenplum/acl/bootstrap-policies.json) две записи дают доступ к разным базам.

```json
[
  {"id":7601,"version":2,"resources":{"database":{"values":["member"]}},"policyItems":[{"roles":["employee"],"accesses":[{"type":"select","isAllowed":true}]}]},
  {"id":7602,"version":3,"resources":{"database":{"values":["direct"]}},"policyItems":[{"users":["alice"],"accesses":[{"type":"select","isAllowed":true}]}]}
]
```

Без `-roles` первый запрос разрешён политикой `7602/3`, второй получает DENY с ID −1. Третья команда передаёт членство `alice` в `employee` и получает ALLOW по `7601/2`.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/acl/bootstrap-policies.json < docs/users/examples/roles-direct.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/acl/bootstrap-policies.json < docs/users/examples/roles-member.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/acl/bootstrap-policies.json -roles docs/users/examples/roles-assigned.json < docs/users/examples/roles-member.json'
```

На холодном старте пропущенный документ, JSON `null`, `{}` и пустой список ролей означают отсутствие членства. Условие `ctx.isInRole('employee')` возвращает `false`, его отрицание возвращает `true`. Остальные условия политики оцениваются обычным образом. В ACL по умолчанию сохраняется имя роли. Раскрытие через `-disable-role-resolution=false` даёт только известные членства.

## Маски и фильтры строк

Типы политики имеют значения `ACCESS=0`, `DATAMASK=1`, `ROWFILTER=2`. Следующие команды проверяют обязательства из [снимка преобразований](../../testdata/greenplum/greenplum_transforms.json).

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/greenplum_transforms.json -tags docs/examples/transform-tags.json -type datamask < docs/examples/mask.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/greenplum_transforms.json -tags docs/examples/transform-tags.json -type rowfilter < docs/examples/rowfilter.json'
```

[Файл назначений](../examples/transform-tags.json) содержит `serviceTags` из того же закреплённого fixture. CLI принимает его отдельным снимком. Для `fixture_reader` выбраны `MASK_CUSTOM`, значение `'redacted'` и условие `amount > 0` для колонки `account`. Фильтр таблицы — `tenant_id = 42`. В HTTP эти обязательства включаются в результат разрешения соответствующего ресурса.

PDP выбирает и возвращает обязательство. Потребитель ответа должен применить его в своём исполняющем слое. Этот комплект не реализует переписывание запросов в пользовательском SQL-расширении.

## Почему ACL отличается от авторизации

`/permissions` описывает доступы из ACL. `/authorize` проверяет конкретного пользователя и контекст. Условная ACL может отображаться как `DENY` при разрешённом конкретном запросе `/authorize`.

При `-disable-role-resolution=false` роли раскрываются в пользователей и группы при первом чтении ACL каждой политики. Смена `RangerRoles` влияет на новые решения `/authorize`. Уже построенная ACL сохраняет прежний состав. Дельта пересоздаёт ACL затронутой политики, полная загрузка — всех. [Общие стадии проверки](../../testdata/greenplum/acl/role-resolution-checks.json)

`-disable-custom-conditions` пропускает обычные условия при оценке ACCESS, масок и фильтров. Запрет JavaScript действует при обоих значениях флага.

## JavaScript в политиках Greenplum

**Любой скрипт в применимой политике даёт `DENY` с причиной `JavaScript execution is disabled`.** Даже условие `true` приводит к отказу. PDP определяет тип условия по `serviceDef`. Правило охватывает условия политики и её записей, в том числе разрешения, запреты, исключения, маски и фильтры строк. Оно действует для `RangerScriptConditionEvaluator`, `RangerScriptTemplateConditionEvaluator` и выражений Ranger вида `${{…}}` в полях, где включена их подстановка.

Снимок со скриптом в политике устанавливается. При проверке запроса учитываются статически определимые ресурс, расписание, субъект и право, для теговой политики также требуется подходящий тег. Динамическая часть имени ресурса может соответствовать любому значению. Например, при статической базе `analytics` и вычисляемом имени таблицы под запрет могут попасть разные таблицы этой базы. Пересекающийся grant не отменяет такой отказ. Независимые политики и права продолжают обрабатываться.

Например, запись для `SELECT` на базе `inventory` содержит следующее условие.

```json
{"type":"_expression","values":["true"]}
```

Команда читает полный снимок и запрос для пользователя `alice`.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/javascript-policy.json < docs/users/examples/eval-allow.json'
```

Ожидаемые поля результата — `isAccessDetermined: true`, `isAllowed: false`, `policyId: 3001`, `policyVersion: 2`, `reason: "JavaScript execution is disabled"`. То же решение возвращается для скрипта с `eval()` и при `-disable-custom-conditions=true`. Настройки запуска для включения JavaScript нет. [Полный снимок](examples/javascript-policy.json) · [Поля HTTP-ответа](http.md#авторизация-одного-доступа)

Обычные значения, например SQL-фильтр `amount > 0`, SQL-выражение маски `'redacted'` и статические имена ресурсов, обрабатываются по правилам Ranger. Запись о принадлежности группе можно задать декларативно полем `groups` в элементе политики. Обычное упоминание слова `eval` в описании или SQL ничего не меняет. [Примеры маски и фильтра](#маски-и-фильтры-строк)

### Выражения в служебных селекторах

PDP принимает снимок с активной подстановкой `${{…}}` в ресурсе фильтра аудита (`ranger.plugin.audit.filters`), в назначении тегов `ServiceTags.serviceResources[].resourceElements` или в селекторе зоны `securityZones.*.resources`. В области такого селектора действует явный `DENY` с той же причиной. Если отказ определил сам селектор, `policyId` равен `-1`, версия политики отсутствует. При обновлении новые ограничения вступают в силу и для доступа, разрешённого предыдущим снимком. Через `/permissions` затронутые права отображаются как запрещённые.

Например, для фильтра аудита на `alice` и `select` зададим статические базу `analytics` и схему `public`, а в поле таблицы укажем `${{true}}`. PDP считает, что этому полю может соответствовать любая таблица. В примере `analytics.public.orders` попадает под запрет, а в базе `archive` разрешение по политике `101/7` продолжает действовать. Для ACL, где нет конкретного пользователя, ограничения применяются консервативно. Условие фильтра по результату доступа также не может сузить область до принятия решения.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/javascript-audit-selector.json < docs/examples/access-select.json'
```

В снимке тегов такое же ограничение по ресурсу задаётся, например, фрагментом `"resourceElements":{"database":{"values":["analytics"]},"schema":{"values":["public"]},"table":{"values":["${{true}}"]}}`. Статические уровни ресурса позволяют определить, какие запросы находятся вне области запрета. [Полный пример фильтра](examples/javascript-audit-selector.json) · [Обновление из Ranger Admin](operations.md#обновления-из-ranger-admin)

В срезе `js-execution-baseline` сохранены реализация, ожидания Rhino и измеренные расхождения прежнего режима. [Результаты исполнения JavaScript](../agents/javascript-baseline.md)

## Регистр имени по JDK 17

При включённом `-name-transformation` команды `ranger-pdp` и `check-access` выбирают правила регистра имён пользователей и групп по флагу `-name-case-locale`. Укажите язык JVM эталонного Ranger, например `-name-case-locale tr-TR` для JVM с `-Duser.language=tr`. По умолчанию действует `root`. Поддерживаются также английский (`en`), турецкий (`tr`), азербайджанский (`az`) и литовский (`lt`), включая теги с регионом. В турецком и азербайджанском режимах имя `IZMIR` при переводе в нижний регистр даёт `ızmır`, в английском — `izmir`. В литовском режиме при переводе `Í` в нижний регистр получается последовательность U+0069 U+0307 U+0301. Эти преобразования меняют имя, по которому PDP ищет разрешение в политике. Режим `upper` также поддерживает расширения вроде `Straße` → `STRASSE`, а `lower` учитывает положение греческой сигмы.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/requestprocessor/case_upper_access.json -name-transformation < docs/users/examples/case-upper-request.json'
```

Команда выбирает ALLOW по `291221/2`. [Набор проверок регистра](../../testdata/greenplum/requestprocessor/case_upper_access.json) содержит исходное и итоговое имя.

## Канонически эквивалентные имена

При встроенном флаге Java `(?c)` класс символов `[é]` принимает `é` и последовательность `e` с комбинируемым акцентом U+0301. Поэтому правило преобразования имени `(?c)[é]` может обработать оба написания. Совпавший текст сохраняет исходное написание при подстановке `$0`.

Эта семантика применяется к классам символов и Unicode-свойствам JDK 17. Составные проверки границы слова `\b` и её отрицания `\B` работают и для символов за пределами BMP, и для промежуточных имён с непарной единицей UTF-16. Например, пользователь `😀` сохраняет своё имя при подстановке `s~(?c)[^x]\bX~M~` и получает SELECT по политике для `😀`. [Снимок и ответы Ranger](../../testdata/greenplum/requestprocessor/word-boundary/)

При вычислении ширины lookbehind Java использует знаковые 32-битные числа. Для имени `xX` замена `s~(?<=(?:a{2147483647}b|x))X~M~` оставляет имя без изменений. Если добавить ещё две буквы `b` перед `|x`, получится `xM`. PDP учитывает это при поиске разрешающей политики. Для некоторых вложенных lookbehind с переполнением ширины сохраняется диагностика совместимости. [Четыре снимка и решения Ranger](../../testdata/greenplum/requestprocessor/lookbehind-limits/) · [Условия совместимости](../../testdata/apache/requestprocessor/README.md)

## Ретроспективные проверки при преобразовании имени

Lookbehind проверяет текст перед текущей позицией и может сохранять группу захвата для подстановки. При правиле `(?<=(aa|a))b` на строке `aaab` JDK выбирает ближайшее начало и захватывает `a`. Цепочка правил в [полном снимке](../../testdata/greenplum/requestprocessor/lookbehind_access.json) преобразует `gp:xqx` в `xR`. Этот пользователь получает SELECT по политике `290022`. Имя `gp:qxx` превращается в `qxx` и получает отказ.

В той же выгрузке правило `(?<=^(.a?))x$` превращает `😀x` в `😀reader` и выбирает разрешение `290022`. Имя `😀ax` остаётся прежним и получает отказ. JDK учитывает предел ширины этого lookbehind в единицах UTF-16.

Пример проверяется следующей командой. Тест включает преобразование имён и сравнивает все 15 входов снимка.

```sh
docker compose run --rm dev go test ./internal/policystore -run TestGreenplumLookbehindPrincipals -count=1
```

## Цепочка правил с промежуточным UTF-16

Правила преобразования имени могут временно получить непарную единицу UTF-16 и исправить её следующим правилом. В [полном снимке](../../testdata/greenplum/requestprocessor/surrogate_access.json) первое правило `(?<=(.))x` с заменой `$1` превращает `😀x` в последовательность с лишним младшим суррогатом UTF-16. Следующее правило `\uDE00` с заменой `S` получает корректное имя `😀S`. Политика `290023` разрешает ему SELECT.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/requestprocessor/surrogate_access.json -name-transformation < docs/users/examples/surrogate-name.json'
```

Флаг `-name-transformation` есть у CLI и сервера. По умолчанию он выключен. Если последняя замена оставила одиночную кодовую единицу UTF-16, политика получает это имя полностью. Такое имя можно сразу передать как JSON escape в поле пользователя, группы или роли. [Политики, входные HTTP-запросы и ответы Ranger](../../testdata/greenplum/requestprocessor/utf16_principals/)

## Политики до первой выгрузки тегов

Назначения тегов поступают отдельно от политик. При отсутствии документа, JSON `null`, `{}` или пустом снимке обработчик не находит назначений. Ресурсные политики продолжают оцениваться. Теговое разрешение срабатывает после получения подходящего назначения.

В [полном примере](../../testdata/greenplum/evaluator-state/full.json) прямой доступ `reader` к базе `plain` разрешён политикой `1900`. Для `tag_reader` база `classified` разрешается политикой `2200` после передачи [назначений CLASSIFIED](../../testdata/greenplum/evaluator-state/tags.json). Три команды возвращают ALLOW, DENY и ALLOW.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/evaluator-state/full.json < docs/users/examples/tags-plain.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/evaluator-state/full.json < docs/users/examples/tags-classified.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/evaluator-state/full.json -tags testdata/greenplum/evaluator-state/tags.json < docs/users/examples/tags-classified.json'
```
