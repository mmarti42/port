# Обычные циклы по группам пользователя

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

На базе `3c7cb9b` сравниваются 429 запросов `POST /authz/v1/authorize`. Это 33 условия и 13 профилей групп. Профили охватывают отсутствие поля, JSON null, пустой массив, одно и несколько имён, дубликаты, коллизии `BB`/`Aa` в обоих порядках, пустую строку, Unicode, null-элемент и смешанный набор со строкой и null. Все Java-ответы получены настоящим `RangerEmbeddedAuthorizer` через Jersey. Политики и ожидаемые полные ответы зафиксированы до принятия реализации.

`for in` получает имена членов Java-множества. В закреплённом JDK 17 это 26 ключей, от `getClass` до `retainAll`. Он не читает значения этих свойств. `for of` получает имена групп в порядке Java Set. Для `["BB","Aa","BB"]` этот порядок равен `BB`, затем `Aa`.

```javascript
var found = false;
for (let group of ctx.getUserGroups()) {
    if (group !== null && String(group) === 'staff') found = true;
}
found
```

В Rhino переменная `let` в этих циклах общая для всех итераций. Сохранённые замыкания видят последний элемент. Это проверено для обоих видов цикла. Переменная `var` верхнего уровня читается через JSR-223 как обычная JS-строка. Локальная переменная функции и переменная `let` сохраняют обёртку Java String. Преобразование `String(group)` позволяет сравнивать содержимое одинаково в этих областях.

Для `const` в заголовке проверенных условий Rhino сообщает синтаксическую ошибку. Оба PDP дают DENY и не выполняют даже предшествующий `ctx.setResult(true)`. Проверены также порядок всех последующих элементов, алиас источника, однократное вычисление источника, затенение имени источника, `break`, `continue`, вложенные циклы, повторный обход, типы и `equals`. Инициализация `ctx.isInGroup` на смешанном null-наборе сохраняет наблюдаемое поведение Ranger.

Изменение `Array.prototype[Symbol.iterator]` не влияет на этот Java Set. До отдельного private for-of frame Go расходился с Java на десяти непустых профилях этого контроля. После исправления все 13 вариантов совпадают. Другим JS-массивам эта специальная ветвь не предоставляется.

## Проверка

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity /fixtures/requestscripts/group-ordinary/verify-java.sh
docker compose --profile verification run --rm --build -v .:/work --entrypoint sh oracle-image /work/oracle/experiments/group-enumeration/verify-ordinary.sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v ./internal/pdprest -run '^TestGreenplumOrdinaryGroupIteration$'
docker compose run --rm dev go test -count=1 ./internal/scriptcheck -run 'Test(OrdinaryIterationIsSpecificToUserGroups|GroupLoopScopeDoesNotChangeStandardGoja)'
docker compose run --rm dev go test -count=1 ./internal/policystore -run '^TestOrdinaryGroupLoopsKeepEvalPolicyDenial$'
```

Все 429 полных HTTP-ответов совпали сразу после установки и после восстановления кеша. В первоначальном native-срезе первая политика `67501` останавливала установку снимка с `expected an enumerable object`. Дополнительные шесть native-проверок сохраняют мотивированный DENY по запрету встроенного `eval` даже при пустых группах и синтаксически неверном `const`.

## Строгая приёмка групп

На `ad706a5` исходный Ranger и Go согласны по всем 33 историческим условиям. Получено 31 ALLOW и два DENY. Сравнение проверяет решение, причину, ID и версию политики. Шесть диагностик выполнения наблюдались на этапе `3c7cb9b`. [33 условия и решения](../group-host-controls.json) · [Исторический протокол](../../../upstream/experiments/group-enumeration/verification-ordinary.json)

Следующая команда запускает семь наборов из обычной полной приёмки Go, включает `GP6_STRICT_ACCEPTANCE=1` и проверяет наличие каждого набора.

```sh
docker compose --profile verification run --rm acceptance-groups
```

| Наборы | Входы |
| --- | ---: |
| Исторические условия, свойства групп, перечисление строк и ролей | 33 + 88 + 154 |
| Обычные циклы и перечисление групп через HTTP | 429 + 78 |
| JS-массив групп и четыре набора для его формы и порядка | 70 + 59 |

Всего строго сверяются 275 решений по отдельным политикам и 636 полных HTTP-ответов на каждой из двух фаз. Для массива групп в 70 запросах совпали 63 решения и семь ответов HTTP с ошибкой. Во время прогона исходный `DirectEvalOracle` проверяет те же 275 условий в профиле Java `parity`. Публичные HTTP-входы в этом профиле обслуживает настоящий `RangerEmbeddedAuthorizer` через Tomcat/Jersey. [Сценарий запуска Go](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/scripts/test-greenplum-groups.sh) · [Профиль Java](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/pdp/verify-pdp)

## Источники и границы

В `NativeJavaObject` Rhino 1.9.1 доступ к `Symbol.iterator` создаёт `JavaIterableIterator`. Его `nextValue` оборачивает элемент Java Set через `WrapFactory`. Обход ключей использует `JavaMembers.getIds`. `IRFactory.createForIn` описывает обе формы и общую лексическую переменную цикла. Сборка и первичные хеши закреплены в [историческом протоколе](../../../upstream/experiments/group-enumeration/verification.json).

Для обычного обхода имён PDP распознаёт `ctx.getUserGroups()` и его локальные ссылки в программе условия. Семантику областей циклов обеспечивает Goja. Отдельно проверяются обычные операции с текущим множеством, включая `size`, `isEmpty` и `contains`. [88 политик для значений групп](../group-host-values.json) · [Перечисление строк и ролей](../string-role-enumeration.json)

[Профили](profiles.json) · [Наблюдаемый порядок и замыкания Java](inventory.json) · [Политики](policies.json) · [429 запросов и полные ответы](http.json) · [Наблюдатель Java](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/experiments/group-enumeration/GroupLoopInventory.java) · [Тест Go](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/pdprest/group_ordinary_test.go)
