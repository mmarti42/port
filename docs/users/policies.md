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

- Роли приходят отдельным `RangerRoles`. Учитываются группы, вложенные роли и `public`. До первого документа членство пустое. Прямые разрешения пользователям продолжают действовать.
- `-use-ranger-groups` добавляет группы из user store, `-use-only-ranger-groups` заменяет ими входные группы. Без этих флагов нативное приложение передаёт группы само. HTTP требует делегирования для присланных групп.
- Атрибут `OWNER` ресурса участвует в политике `{OWNER}`. В HTTP присланные атрибуты ресурса требуют делегирования.
- Назначения тегов — отдельный `ServiceTags`. Сами теговые политики находятся в `ServicePolicies.tagPolicies`. У тегов есть способ сопоставления ресурса и периоды действия.
- Зона выбирает собственный ресурсный репозиторий и связанные теговые политики. Она не определяется одним совпадением строки имени таблицы.

Детальные сочетания приоритетов и исключений проверяются [матрицей](../GREENPLUM-6-COVERAGE.md). Готовые входы включают [теги](../../testdata/greenplum/greenplum_tags.json), [зоны](../../testdata/greenplum/zones/greenplum_zones.json) и [ACL](../../testdata/greenplum/acl/greenplum_permissions.json).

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

`-disable-custom-conditions` пропускает штатные и скриптовые условия при оценке ACCESS, масок и фильтров. Значение по умолчанию — `false`. Порядок выбора и policy ID могут измениться. В ACL исходные условия отдельных записей всё ещё считаются условными. Этот параметр не удаляет сами SQL-выражения маски или фильтра. [Проверенные случаи](../../testdata/greenplum/plugin_options/custom_conditions/cases.json)

## Границы совместимости

JavaScript исполняет Goja. Эталон наших проверок штатных условий использует Rhino в Java. Поддержанные объекты, функции, замыкания, массивы, `Map`, `Set` и request expressions перечислены в [матрице](../GREENPLUM-6-COVERAGE.md). Прямой `eval` принимает строковый литерал или строку JavaScript, полученную во время запроса. Косвенный `eval`, конструктор `Function` и неподдержанные Java-привязки дают диагностику.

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

Литерал проверяется при установке политики, включая вложенный `eval`. Пустой вызов возвращает `undefined`. Заведомо нестроковый аргумент возвращается без исполнения. Строка из запроса проверяется перед выполнением по правилам следующего раздела.

### Несколько аргументов eval

Аргументы вычисляются слева направо по одному разу. Источником служит только первый аргумент. Поэтому `eval('false','true')` возвращает false. В выражении `let n=1; eval('n===4', n+=3)` поздний аргумент сначала меняет `n`, а исполняемый текст видит значение 4. Исключение из позднего аргумента останавливает исполнение источника.

[Полный пример](examples/eval-arguments-policy.json) использует это условие и разрешает запрос политикой `3001/2`.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/eval-arguments-policy.json < docs/users/examples/eval-allow.json'
```

Java String в первом аргументе сохраняет свой тип. Для `alice` выражение `eval(ctx.getUser(),false).equals('alice')` возвращает true. Дополнительные строки не исполняются как новые программы.

### Синтаксическая ошибка условия

В проверенном наборе статическая ошибка разбора не запускает ни одной инструкции условия. Например, `ctx.setResult(true); let n = ;` получает false. Политика при этом загружается. Для шаблонного условия ожидаемые значения `no` или `false` инвертируют этот результат. При обновлениях такое поведение проверено вместе с ACCESS, маской и фильтром.

Некоторые конструкции Rhino остаются явными диагностиками Go, включая `for each`, expression closure и невалидный литерал внутри direct eval. Неизвестная привязка также сохраняет диагностику. [Общие условия и границы](../../testdata/greenplum/requestscripts/static-syntax.json)

## Прямой eval со строкой из запроса

Автор политики может явно выбрать поле контекста как исполняемый текст.

```js
eval(String(ctx.getRequestContextAttribute('code')))
```

В [полном снимке](examples/runtime-eval-policy.json) это условие проверяет доступ к `inventory`. Первый запрос передаёт `code` со значением `ctx.isInGroup('staff')` и получает ALLOW по `3001/2`. Второй передаёт проверку отсутствующей группы и получает DENY.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/runtime-eval-policy.json < docs/users/examples/runtime-eval-allow.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies docs/users/examples/runtime-eval-policy.json < docs/users/examples/runtime-eval-deny.json'
```

Нативный CLI читает `context.code`. В публичном HTTP-запросе используется `context.additionalInfo.code`. Вызов `String(...)` преобразует Java-строку из Ranger-контекста в исполняемую строку JavaScript. Без преобразования Java-строка возвращается как значение.

Входной текст может читать и менять внешние локальные переменные с сохранением их статического типа. Результатом могут быть boolean, number, string, `null` или `undefined`. Возвращение объекта, смена типа внешней переменной, верхнеуровневые объявления `var`/`let`/`const`/функций и неизвестные привязки дают диагностику. Повторная динамическая загрузка текста из уже динамического `eval` пока не поддержана. Макросы в поступившем тексте повторно не подставляются. У пойманной ошибки доступно `.name`. Явно созданный `Error` допускает прямое чтение `.name` и `.message`. Диагностика неподдержанной привязки сохраняется даже при `try/catch`.

## Последовательные фрагменты шаблона

Фрагменты `${{...}}` одного шаблона используют общую область переменных. В шаблоне `A${{var n=4;}}B${{n}}` объявление даёт пустую подстановку, а следующий фрагмент читает `4`. Получается `AB4`. У прямого `eval` внутри обычной функции действуют [правила локальных объявлений](#локальная-переменная-в-прямом-eval).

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

`ctx.getUserGroups().contains(null)` проверяет настоящий null-элемент входного набора. В общем примере пользователь `reader` с `groups:[null]` получает ALLOW по `292000/3`. С `groups:[""]` та же запись получает DENY. Пустая строка остаётся отдельным именем.

```json
{"users":["reader"],"accesses":[{"type":"select","isAllowed":true}],"conditions":[{"type":"script","values":["ctx.getUserGroups().contains(null)"]}]}
```

[Общий снимок и 196 запросов](../../testdata/greenplum/requestprocessor/null_group_scripts.json) проверяются через настоящий публичный authorizer. В него также входят ленивые `IS_IN_GROUP` и JSON-привязки `UGNAMES`/`UGA`. Смешанный набор null и строк может вызвать ошибку сортировки при ранней подготовке JSON-контекста. Если подготовка выполняется лениво внутри проверки группы, Rhino позволяет перехватить `JavaException` и проверить `.name`. Эти два места ошибки имеют разные результаты.

```sh
docker compose run --rm dev go test ./internal/authz -run TestNullableGroupScripts -count=1
```

## Локальная переменная в прямом eval

В скриптовом условии политики Greenplum вызов `eval` со строковым литералом внутри обычной функции может объявить локальную переменную. Этот пример разрешает доступ пользователю из группы `staff`. При повторном вызове для другого пользователя членство вычисляется заново.

```javascript
function allowed(group) {
    return eval('var result=ctx.isInGroup(group); result');
}
allowed('staff')
```

В обычном режиме поддержаны также объявления локальных функций, которые читают параметры вызывающей функции. В строгом режиме можно присвоить значение уже объявленной переменной или параметру. Для нового имени в строгом режиме, объявления на верхнем уровне и объявления в строке, полученной из запроса, действуют отдельные ограничения. Из 31 проверенного условия Go повторил 22 решения Ranger. Восемь условий дали диагностику при загрузке, одно — при вычислении. Ещё 14 полных ответов совпали при чередовании пользователей и версий политики. [Условия и результаты](../../testdata/greenplum/requestscripts/eval-declarations.json) · [Смена версии и пользователя](../../testdata/greenplum/requestscripts/declaration-isolation.json)
