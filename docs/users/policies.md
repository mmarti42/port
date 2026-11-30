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

В скрипте политики можно читать имя пользователя как `ctx.user` или `ctx.getUser()`, группы как `ctx.userGroups` или `ctx.getUserGroups()`. Проверены также `ctx.action`, `ctx.clientIPAddress`, `ctx.sessionId` и `ctx.resource`. Значение зависит от того, какие данные передала точка входа. В пяти проверенных профилях публичного HTTP-запроса `ctx.sessionId` и `ctx.resource` вернули `null`. [Примеры с заполненными и отсутствующими полями](../../testdata/greenplum/requestscripts/ctx-beans/README.md)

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

`-disable-custom-conditions` пропускает обычные условия при оценке ACCESS, масок и фильтров. Например, grant может сработать после пропуска его ограничивающего условия. Значение по умолчанию — `false`. Проверка политики на запрещённый `eval` действует при обоих значениях флага. [Тесты пропуска условий](../../testdata/greenplum/plugin_options/custom_conditions/cases.json)

## Границы совместимости

JavaScript исполняет Goja. Объекты, функции, замыкания, массивы, `Map`, `Set` и выражения запросов описаны в [матрице поддержки](../GREENPLUM-6-COVERAGE.md).

Выражение `String(ctx.getAction()).isWellFormed()` проверяет корректность пар UTF-16. Чтобы получить копию строки с заменой каждой непарной единицы на U+FFFD, используйте `toWellFormed()`. У поля `REQ.action` сохраняются исходные кодовые единицы. [Примеры политик на одинаковых запросах Java и Go](../../testdata/greenplum/requestscripts/well-formed/README.md)

Политики могут применять `Math.f16round` при сравнении с числовым порогом. Метод повторяет округление Rhino 1.9.1, включая знак нуля. Например, при входе `2 ** -15` результат равен `+0`. [Числовые примеры и 64 ответа Greenplum](../../testdata/greenplum/requestscripts/math-f16round/README.md)

Методы `ctx.isAccessTimeBefore`, `ctx.isAccessTimeAfter` и `ctx.isAccessTimeBetween` принимают часовой пояс Java. Например, `PST` обозначает `America/Los_Angeles` и учитывает переход на летнее время. Чтобы сохранить одно смещение круглый год, используйте `GMT-08:00`. Пояс зависит от регистра. `GMT+05:30` задаёт смещение, а для неизвестного `gmt+05:30` Ranger использует GMT. У `Between` начало включительно, конец исключительно. [Тестовые политики](../../testdata/greenplum/embedded/script-time-zones.json)

В условиях времени Ranger принимает поля переменной ширины и десятичные цифры BMP, например `２０２７/０２/０３ ４:５:６`. При системном поясе `America/New_York` метод `ctx.isAccessTimeAfter('2027/3/14 2:30:00')` переносит пропущенные часы на 03:30 и вернёт `true` сразу после 07:30 UTC. В осеннем повторе 01:30 соответствует более позднему моменту. Метод `ctx.getTagAttributeAsDate` строго проверяет дату тега и возвращает `null` для пропущенного местного времени. В стандартном формате Atlas окончание `Z` — литерал формата. [Запросы и политики календарной проверки](../../testdata/greenplum/requestscripts/date-calendar)

Ranger раскрывает макрос `IS_IN_GROUP` по границам слова в исходном тексте JavaScript, в том числе внутри строкового литерала. Сочетание буквы и следующего за ней комбинируемого знака может быть частью одного слова. Обычный вызов `IS_IN_GROUP('staff')` проверяет членство в группе. [Примеры политик](../../testdata/greenplum/embedded/macro-boundaries.json)

Следующие условия проверены в обоих движках без `eval`.

| Условие | Ranger 2.9.0 с Rhino 1.9.1 | Go PDP |
|---|---|---|
| Внутри функции `ctx.getUser() === ctx.getAction()`, оба поля получены из HTTP JSON и содержат строку `alice` | DENY | DENY. Сохраняется происхождение двух объектов декодера |
| `var c=0; for each(var x in ctx.getUserGroups()) c++; c>0` для пользователя с группой `staff` | ALLOW | ALLOW. Цикл получает 26 членов Java-множества, включая методы и признак пустоты |
| `Function('return true')()` | ALLOW | ALLOW. Тело компилируется при загрузке снимка и исполняется изолированно. [Допустимые аргументы, примеры и ограничения](../../testdata/greenplum/requestscripts/closed-function-literals/README.md) |

Повторное чтение того же строкового поля, например `ctx.getUser() === ctx.getUser()`, сохраняет идентичность. У двух разных полей с одинаковым текстом результат в Java зависит от того, передал ли вызывающий один объект `String` или два. Для проверки содержимого используйте `ctx.getUser().equals(ctx.getAction())` или `String(ctx.getUser()) === String(ctx.getAction())`. [Нативные и HTTP-примеры Apache](../../testdata/greenplum/requestscripts/string-identities/README.md)

Отдельная [HTTP-проверка происхождения строк](../../oracle/experiments/http-string-identity/README.md) воспроизводит общую Java-ссылку при JSON Boolean и изменение идентичности после преобразования имени. В проверенных 621 запросах полные HTTP-ответы совпадают. Для обычного нативного входа сохранены 102 контрольные диагностики неизвестной Java-ссылки. Для email→name поддержаны свежий локальный UserStore, штатный Admin и восстановленный JSON-кэш этих источников. Сохраняются происхождение ключей и значений, порядок dedup и новое декодирование кэша. Материализованный MultiSource сохраняет unknown. [Проверка Admin/cache](../../oracle/experiments/http-string-identity/product-email/README.md). Для сравнения текста используйте `equals` или `String(value)`.

При поиске пользователя по email результат `===` в самом Ranger может измениться после перезапуска с тем же текстом имени. У Admin на результат также влияет порядок дедупликации строк в UserStore. Для проверки, что имя и действие содержат один и тот же текст, `ctx.getUser().equals(ctx.getAction())` сохраняет результат в этих случаях. [Сравнение 15 способов загрузки и восстановления](../../oracle/experiments/http-string-identity/email-sources/README.md)

В преобразовании имён поддержан значительный набор Java Pattern. Оставшиеся ограничения UTF-16, lookbehind и отдельных замен закреплены в [корпусе RegEx](../../testdata/apache/requestprocessor/README.md). Для неподдерживаемого правила возвращается диагностика.

## Запрет JavaScript eval

Автор политики может поместить JavaScript в условие `_expression`. При проверке доступа его выполняет PDP. Например, `ctx.isInGroup('staff')` читает группы из контекста запроса. Если условие обычно возвращает `true`, соответствующая запись политики участвует в решении. Эффект зависит также от её типа, ресурса, пользователя и права. Обычный запрос SQL передаёт сведения о доступе. Исходный текст условия приходит с политиками Ranger. [Динамические выражения в Apache Ranger](https://apache.github.io/ranger/blog/dynamic-expressions/)

В Go-порте скрипт исполняется в Goja внутри процесса PDP. Ему доступны методы Ranger-контекста и явно добавленные объекты JavaScript. Порт не предоставляет скрипту файловый API, сетевой клиент и загрузку произвольных Java-классов. Для отдельного запуска программы установлен таймер прерывания в одну секунду. Общей квоты памяти на скрипт и общего бюджета всех скриптов запроса нет. Право изменять скриптовые политики позволяет менять логику доступа и влиять на нагрузку PDP. [Какие объекты получает скрипт и как он запускается](../../internal/policyevaluator/script.go)

Если применимая политика Greenplum содержит JavaScript с обращением к встроенному `eval`, Go PDP возвращает `DENY` с причиной `JavaScript eval is disabled`. Это намеренное отличие от Apache Ranger. Решение содержит ID и версию политики. Посторонние политики в том же снимке продолжают работать.

Например, замените `eval("ctx.isInGroup('staff')")` на `ctx.isInGroup('staff')`, если условие должно проверять группу. Текст `"eval()"` в строке или комментарии сам по себе доступу не препятствует. Для вызова `eval` в недостижимой ветви или внутри `try/catch` действует тот же запрет.

Запрет охватывает и чтение встроенной функции как значения, включая присваивание псевдониму и `typeof eval`. Он также учитывает код в телах функций, которые скрипт не вызвал. Локальный параметр с именем `eval` или обычный метод пользовательского объекта проверяются по их собственному значению.

Неподдерживаемая конструкция, которая вычисляет имя свойства глобального объекта только из данных запроса, может получить обычную диагностику при установке снимка. Этот путь отличается от явной ссылки на встроенный `eval`, для которой PDP принимает снимок и возвращает мотивированный отказ.

Если `eval` найден в одном правиле, запрет распространяется на область всей этой политики. Пересекающееся разрешение другой политики его не отменяет. Для скрипта внутри имени ресурса PDP применяет запрет ко всем значениям динамической части и сохраняет остальные статически заданные уровни. Например, при статической базе `analytics` и вычисляемом имени таблицы ограничение остаётся в пределах `analytics`.

Область запрета учитывает расписание политики, ресурс, пользователя, группу или роль и запрошенное право. Если в политике есть только настройка аудита и нет правил доступа, одно наличие `eval` в её условии не меняет разрешение из другой политики. Для теговой политики учитываются назначение тега и настройка загрузки теговых политик. Запрет действует и при пропуске пользовательских условий через `-disable-custom-conditions`.

Для проверки подходит [политика 3001 версии 2](examples/eval-policy.json). Запросы с группой `staff` и без неё попадают под это правило. В ответе HTTP причина находится в `reason` и в `permissions.select.access.reason`. В CLI ей соответствует поле `reason` рядом с `isAllowed` и `policyId`.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/eval-policy.json < docs/users/examples/eval-allow.json'
```

### Синтаксическая ошибка условия

В проверенном наборе статическая ошибка разбора не запускает ни одной инструкции условия. Например, `ctx.setResult(true); let n = ;` получает false. Политика при этом загружается. Для шаблонного условия ожидаемые значения `no` или `false` инвертируют этот результат. При обновлениях такое поведение проверено вместе с ACCESS, маской и фильтром.

Обычные функции Rhino с телом-выражением работают и в Go. Например, `function same(n) n; same(true)` разрешает доступ в обоих движках. Цикл `for each` перебирает значения перечислимых свойств JavaScript-объекта. Он пропускает пустые позиции разреженного массива и учитывает прототип.

Для проверки членства в группе используйте `ctx.isInGroup('staff')`, для подсчёта групп — `ctx.getUserGroups().size()`. Если условию нужны сами имена, их можно перебрать в массиве `UGNAMES`. В примере ниже доступ получает член группы `staff`.

```js
var found = false;
for each (var name in UGNAMES) {
    if (name === 'staff') found = true;
}
found
```

При обходе `ctx.getUserGroups()` оба PDP перечисляют 26 членов Java-множества даже при пустом списке групп. Это методы, булево свойство `empty` и значение `class`. Вызов `typeof` для последнего вызывает ошибку Rhino `InternalError`, которую Go воспроизводит. Для обхода самих имён подходит `ctx.getUserGroups().toArray()`. Этот новый массив сохраняет порядок множества Ranger. `UGNAMES` сортирует имена. Все 78 исходных ответов для коллекции и 129 ответов для массива совпали после установки и восстановления кеша. Вызовы и исследование непрозрачных Java-членов остаются диагностикой. [Политики и границы for each](../../oracle/experiments/group-enumeration/README.md) · [Массив групп](../../testdata/greenplum/requestscripts/group-array-acceptance/README.md)

Для самого `ctx.getUserGroups()` поддержаны также обычные циклы. `for in` получает имена членов объекта, `for of` получает группы в порядке множества Ranger. В Rhino `let` здесь использует общую переменную цикла. Для сравнения имени с JS-литералом подходит `String(group) === 'staff'`. В отдельном наборе совпали все 429 полных HTTP-ответов после установки и восстановления кеша. Другие Java-контейнеры этим расширением не охвачены. [Примеры, типы переменных и команды](../../testdata/greenplum/requestscripts/group-ordinary/README.md)

Обычное отсутствующее имя теперь даёт `ReferenceError` и допускает проверку через `typeof`. Для неизвестного метода `ctx` и недоступного API хоста снимок отклоняется при установке. [Общие условия и границы](../../testdata/greenplum/requestscripts/static-syntax.json) · [Условия с отсутствующими именами](../../testdata/greenplum/embedded/absent-identifiers.json)

Ограничение распространяется и на [политику, передающую в eval текст из запроса](examples/runtime-eval-policy.json). Значение поля `code` не меняет отказ.

### Отсутствующее имя в скрипте

Если политика обращается к обычному необъявленному имени, например `test`, Rhino и Goja выбрасывают `ReferenceError`. Условие может перехватить его через `catch`. Выражение `typeof test === 'undefined'` возвращает `true`. При неперехваченном исключении Ranger использует последнее значение `ctx.setResult`, по умолчанию `false`. Для `missingCall(ctx.setResult(true))` ошибка возникает при поиске функции, до выполнения аргумента. Эти правила проверены для доступа, выбора маски и фильтра строк. [Политики Greenplum](../../testdata/greenplum/embedded/absent-identifiers.json)

Для неподдерживаемого Java-класса, метода `ctx` или внешнего API, например `require`, проверка по-прежнему сообщает ошибку установки политики. Обращение к встроенному `eval` даёт явный отказ по правилам выше.

## Последовательные фрагменты шаблона

Фрагменты `${{...}}` одного шаблона используют общую область переменных. В шаблоне `A${{var n=4;}}B${{n}}` объявление даёт пустую подстановку, а следующий фрагмент читает `4`. Получается `AB4`.

Подтверждённая синтаксическая ошибка фрагмента даёт пустую подстановку. Соседние фрагменты продолжают работу с прежними значениями. Обращение к отсутствующему свойству может дать текст `undefined`, поэтому оно отличается от фрагмента с одним объявлением. [Проверенные результаты](../../testdata/greenplum/requestscripts/outer-completion.json)

```sh
docker compose run --rm dev go test ./internal/policyevaluator -run TestApacheRequestScriptValues -count=1
```

## Регистр имени по JDK 17

Преобразование регистра имён соответствует JDK 17 для Locale.ROOT и en_US. Например, upper превращает `Straße` в `STRASSE`. Учитываются контекст греческой сигмы и символы вне основной плоскости Unicode. Турецкий и литовский режимы JVM не поддержаны.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/requestprocessor/case_upper_access.json -name-transformation < docs/users/examples/case-upper-request.json'
```

Команда выбирает ALLOW по `291221/2`. [Набор проверок регистра](../../testdata/greenplum/requestprocessor/case_upper_access.json) содержит исходное и итоговое имя.

## Канонически эквивалентные имена

При встроенном флаге Java `(?c)` класс символов `[é]` принимает `é` и последовательность `e` с комбинируемым акцентом U+0301. Поэтому правило преобразования имени `(?c)[é]` может обработать оба написания. Совпавший текст сохраняет исходное написание при подстановке `$0`.

Эта семантика применяется к классам символов и Unicode-свойствам JDK 17. При переполнении вычисляемой ширины некоторых lookbehind либо при использовании неподдержанного составного выражения на уже полученном имени с непарным суррогатом PDP сообщает ошибку совместимости. [Закреплённые случаи и ограничения](../../testdata/apache/requestprocessor/README.md)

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

### Одиночная кодовая единица в имени

В [снимке политик](../../testdata/greenplum/requestscripts/principal-units/policies.json) условие для базы `script_0` вызывает `ctx.getUser().equals('n\ud800')`. Первый запрос получает SELECT по политике `57100` версии `1`. Во втором после `n` стоит символ замены U+FFFD, и PDP возвращает DENY с ID −1. В командах ниже CLI читает исходный JSON через stdin и получает escape-последовательность из файла.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/requestscripts/principal-units/policies.json < docs/users/examples/utf16-user.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/requestscripts/principal-units/policies.json < docs/users/examples/utf16-replacement.json'
```

Скрипт сохраняет эти различия при чтении `ctx.getUser()`, `REQ.user`, массивов `UGNAMES` и `URNAMES`, а также при `JSON.parse(JSON.stringify(REQ.user))`. Строка результата `${{REQ.user}}` сохраняет исходные единицы. В исходном тексте скрипта одиночную единицу можно записать JS-экранированием, как в условии выше. [HTTP-примеры](../../testdata/greenplum/requestscripts/principal-units/http.json) · [Подстановки](../../testdata/greenplum/requestscripts/principal-units/templates.json)

## Глобальные переменные скрипта

Область переменной влияет на `.equals()`. Для пользователя `alice` выражение `ctx.getUser().equals({toString:function(){return 'alice'}})` даёт `false`. Строка из `ctx.getRequestContextAttribute('left')` при значении `"alice"` ведёт себя так же, в том числе внутри функции. Если записать результат этого getter в глобальную `var s`, сравнение `s.equals(...)` с тем же объектом даёт `true`. Для обычного аргумента-строки `'alice'` все три формы совпадают. [Контрольные решения Ranger](../../testdata/greenplum/requestscripts/host-string-equals/witnesses.json)

Ranger хранит глобальные переменные скрипта в Java Bindings. В условии `var x; typeof x === 'string'` результат равен `true`. Чтение `x` даёт строку `'undefined'`. Внутри `function f(){var x; return typeof x}` вызов `f()` возвращает `'undefined'` как результат оператора `typeof` над локальным значением. После `var who=ctx.getUser()` выражение `who.equalsIgnoreCase('ALICE')` разрешает доступ пользователю `alice` в проверенной политике.

Если штатный код сравнивает через `===` объекты двух разных Java-полей с одинаковым текстом, PDP может сообщить об отсутствии информации об идентичности этих объектов. Для проверки самого имени используйте `ctx.getUser().equals('alice')` или `String(ctx.getUser()) === 'alice'`. Из 50 публичных сценариев 49 воспроизвели решение Ranger, один закрепляет эту диагностику. [Условия и решения](../../testdata/greenplum/requestscripts/jsr223-policies.json) · [Последовательности фрагментов](../../testdata/greenplum/requestscripts/jsr223-bindings.json)

## Политики до первой выгрузки тегов

Назначения тегов поступают отдельно от политик. При отсутствии документа, JSON `null`, `{}` или пустом снимке обработчик не находит назначений. Ресурсные политики продолжают оцениваться. Теговое разрешение срабатывает после получения подходящего назначения.

В [полном примере](../../testdata/greenplum/evaluator-state/full.json) прямой доступ `reader` к базе `plain` разрешён политикой `1900`. Для `tag_reader` база `classified` разрешается политикой `2200` после передачи [назначений CLASSIFIED](../../testdata/greenplum/evaluator-state/tags.json). Три команды возвращают ALLOW, DENY и ALLOW.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/evaluator-state/full.json < docs/users/examples/tags-plain.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/evaluator-state/full.json < docs/users/examples/tags-classified.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/evaluator-state/full.json -tags testdata/greenplum/evaluator-state/tags.json < docs/users/examples/tags-classified.json'
```

## Null-группа в скриптовом условии

Если условие ловит исключение и принимает решение по тексту `String(e)`, результат может зависеть от JVM. Go воспроизводит подробное сообщение JDK 17. В прогретой HotSpot оптимизация `OmitStackTraceInFastThrow` может убрать подробности повторяющегося `NullPointerException`. Для исходной политики `edge9` и групп `[null, ""]` подробное сообщение содержит `anotherString` и даёт ALLOW. На JVM, опустившей это сообщение, тот же запрос дал DENY. [Условие и запросы](../../testdata/greenplum/requestprocessor/null_group_scripts.json)

`ctx.getUserGroups().contains(null)` проверяет настоящий null-элемент входного набора. В общем примере пользователь `reader` с `groups:[null]` получает ALLOW по `292000/3`. С `groups:[""]` та же запись получает DENY. Пустая строка остаётся отдельным именем.

```json
{"users":["reader"],"accesses":[{"type":"select","isAllowed":true}],"conditions":[{"type":"script","values":["ctx.getUserGroups().contains(null)"]}]}
```

[Общий снимок и 196 запросов](../../testdata/greenplum/requestprocessor/null_group_scripts.json) проверяются через настоящий публичный authorizer. В него также входят ленивые `IS_IN_GROUP` и JSON-привязки `UGNAMES`/`UGA`. Смешанный набор null и строк может вызвать ошибку сортировки при ранней подготовке JSON-контекста. Если подготовка выполняется лениво внутри проверки группы, Rhino позволяет перехватить `JavaException` и проверить `.name`. Эти два места ошибки имеют разные результаты.

```sh
docker compose run --rm dev go test ./internal/authz -run TestNullableGroupScripts -count=1
```

[Сравнение SpiderMonkey и Rhino на исходных тестах Greenplum](../../oracle/experiments/spidermonkey/README.md)

### Порядок имён и значений тегов в JavaScript

Для проверки даты из атрибута тега доступны `ctx.getTagAttributeAsDate()` и `ctx.getAsDate()`. Штатный Greenplum PDP принимает `yyyy/MM/dd` и `yyyy-MM-dd'T'HH:mm:ss.SSS'Z'`. Буква `Z` во втором формате буквальная, поэтому при сравнении таких дат имеет значение часовой пояс процесса PDP. Для исторических дат календарь Ranger переходит с 4 на 15 октября 1582 года. [Примеры политик, часовых поясов и конфигурации](../../testdata/greenplum/tag-dates/README.md)

При нескольких назначенных тегах одного типа `ctx.getAttributeValueForAllMatchingTags` и `GET_TAG_ATTR_CSV` возвращают значения в порядке сравнения Java-строк по UTF-16. Тот же порядок используется для `TAG_NAMES_CSV` и `TAG_ATTR_NAMES_CSV`. Это важно, если условие сравнивает весь список с ожидаемой строкой. Например, U+10000 идёт перед U+E000. [Политики и 20 запросов Greenplum](../../testdata/greenplum/greenplum_tag_scripts.json)
