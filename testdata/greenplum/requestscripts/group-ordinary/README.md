# Обычные циклы по группам пользователя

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

Два старых install-диагноза из набора 33 условий закрыты. В нём теперь 27 совпадений и шесть диагностик выполнения. Строгий запуск остаётся красным на этих шести входах. В девяти скриптовых наборах остаются 18 поимённых несовпадений. Это счётчик этих наборов на данной базе. [Протокол шага](../../../../oracle/experiments/group-enumeration/verification-ordinary.json)

## Источники и границы

В `NativeJavaObject` Rhino 1.9.1 доступ к `Symbol.iterator` создаёт `JavaIterableIterator`. Его `nextValue` оборачивает элемент Java Set через `WrapFactory`. Обход ключей использует `JavaMembers.getIds`. `IRFactory.createForIn` описывает обе формы и общую лексическую переменную цикла. Сборка и первичные хеши закреплены в [историческом протоколе](../../../../oracle/experiments/group-enumeration/verification.json).

Новый вид контейнера определяется проверкой `ctx.getUserGroups()` и его алиасов в программе условия. Другие Java Set сохраняют прежнюю диагностику. Java-методы и `Class` не получают дополнительных операций. Не подключены JVM, рефлексия или внешние API. Стандартный Goja сохраняет обычные лексические области циклов. Для шаблонов с несколькими JS-фрагментами и неизвестным происхождением источника этот набор не устанавливает новую гарантию.

[Профили](profiles.json) · [Наблюдаемый порядок и замыкания Java](inventory.json) · [Политики](policies.json) · [429 запросов и полные ответы](http.json) · [Наблюдатель Java](../../../../oracle/experiments/group-enumeration/GroupLoopInventory.java) · [Тест Go](../../../../internal/pdprest/group_ordinary_test.go)
