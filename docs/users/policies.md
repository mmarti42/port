# Политики и результат

## Что загружается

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

- Роли приходят отдельным `RangerRoles`. Учитываются группы, вложенные роли и `public`. Для условных обращений к ролям снимок может требоваться уже при загрузке.
- `-use-ranger-groups` добавляет группы из user store, `-use-only-ranger-groups` заменяет ими входные группы. Без этих флагов нативное приложение передаёт группы само. HTTP требует делегирования для присланных групп.
- Атрибут `OWNER` ресурса участвует в политике `{OWNER}`. В HTTP присланные атрибуты ресурса требуют делегирования.
- Назначения тегов — отдельный `ServiceTags`. Сами теговые политики находятся в `ServicePolicies.tagPolicies`. У тегов есть способ сопоставления ресурса и периоды действия.
- Зона выбирает собственный ресурсный репозиторий и связанные теговые политики. Она не определяется одним совпадением строки имени таблицы.

Детальные сочетания приоритетов и исключений проверяются [матрицей](../GREENPLUM-6-COVERAGE.md). Готовые входы включают [теги](../../testdata/greenplum/greenplum_tags.json), [зоны](../../testdata/greenplum/zones/greenplum_zones.json) и [ACL](../../testdata/greenplum/acl/greenplum_permissions.json).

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

`-disable-custom-conditions` пропускает штатные и скриптовые условия при оценке ACCESS, масок и фильтров. Значение по умолчанию — `false`. Порядок выбора и policy ID могут измениться. В ACL исходные условия отдельных записей всё ещё считаются условными. Этот параметр не удаляет сами SQL-выражения маски или фильтра. [Проверенные случаи](../../testdata/greenplum/plugin_options/custom_conditions/cases.json)

## Границы совместимости

JavaScript исполняет Goja. Эталон наших проверок штатных условий использует Rhino в Java. Поддержанные объекты, функции, замыкания, массивы, `Map`, `Set` и request expressions перечислены в [матрице](../GREENPLUM-6-COVERAGE.md). Прямой `eval` поддержан для заранее проверенного строкового литерала. Динамически построенный код, косвенный `eval` и конструктор `Function` дают диагностику. Неизвестная привязка или Java-класс также даёт диагностику.

В преобразовании имён поддержан значительный набор Java Pattern. Оставшиеся ограничения UTF-16, lookbehind и отдельных замен закреплены в [корпусе RegEx](../../testdata/apache/requestprocessor/README.md). Для неподдерживаемого правила возвращается диагностика.

## Прямой eval и проверка группы

Условие политики может вызвать `eval` со строковым литералом и прочитать локальную переменную вызывающей функции.

```js
function passes(group) {
    return eval("ctx.isInGroup(group)");
}
passes("staff")
```

[Полный снимок](examples/eval-policy.json) разрешает чтение базы `inventory` при выполнении этого условия. Запрос с группой `staff` получает ALLOW и политику `3001/2`. Запрос без группы получает DENY и ID −1.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/eval-policy.json < docs/users/examples/eval-allow.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/eval-policy.json < docs/users/examples/eval-deny.json'
```

Исполняемый текст должен быть одним строковым литералом. Внутренний текст проверяется при установке политики, включая вложенный `eval`. Выражения `eval(String(ctx.getUser()))` и `eval("HAS_" + "NO_TAG")` возвращают ошибку `direct eval of JavaScript source requires a string literal`. Объявления `var`, `let`, `const` и функций внутри `eval` также пока диагностируются. Пустой вызов возвращает `undefined`. Заведомо нестроковый аргумент возвращается без исполнения.

## Канонически эквивалентные имена

При встроенном флаге Java `(?c)` класс символов `[é]` принимает `é` и последовательность `e` с комбинируемым акцентом U+0301. Поэтому правило преобразования имени `(?c)[é]` может обработать оба написания. Совпавший текст сохраняет исходное написание при подстановке `$0`.

Эта семантика применяется к классам символов и Unicode-свойствам JDK 17. Для сложного lookbehind с каноническим классом и результатов с одиночным суррогатом остаётся явная диагностика. [Закреплённые случаи и ограничения](../../testdata/apache/requestprocessor/README.md)
