# Значения Java-множества в for each

В Ranger 2.9.0 с Rhino 1.9.1 и закреплённым JDK 17 цикл `for each(var g in ctx.getUserGroups())` получает члены Java-объекта. В измеренном `Collections.UnmodifiableSet` это 24 функции, булево свойство `empty` и сырой `java.lang.Class`. Имя группы `staff` в этом перечислении отсутствует. Обычный способ проверить членство — `ctx.isInGroup('staff')`.

```javascript
var count = 0;
for each (var member in ctx.getUserGroups()) count++;
count === 26
```

Это условие разрешает доступ даже при пустом множестве групп. Следующее условие получает DENY после ошибки Rhino `InternalError` на значении `class`.

```javascript
var functions = 0;
for each (var member in ctx.getUserGroups()) {
    if (typeof member === 'function') functions++;
}
functions === 24
```

Go PDP воспроизводит подсчёт, булевы проверки, идентичность возвращённых членов и этот результат `typeof`. Значения получаются при присваивании переменной цикла. `break`, `continue` и короткое замыкание могут пропустить неподходящую операцию. Ошибку `typeof class` можно поймать по имени `InternalError`. Предыдущее `ctx.setResult(true)` сохраняется при непойманной ошибке так же, как в Ranger.

Java-методы и `Class` представлены непрозрачными значениями. Их вызов, приведение к строке и чтение свойств получают явную диагностику Go. Перехват ошибки в политике не превращает эту диагностику в ALLOW. Произвольные Java API не подключены. Обычный `for in` по этому контейнеру получает ключи, а `for of` получает группы. Перечисление других Java-объектов требует отдельной проверки. [429 HTTP-контролей обычных циклов](../../../testdata/greenplum/requestscripts/group-ordinary/README.md)

## Воспроизведение

Выполните команды из корня Go PDP. Первый запуск компилирует небольшой наблюдатель рядом с исходными библиотеками Ranger. Он повторяет 33 условия в трёх отдельных JVM, проверяет порядок всех Java-членов и выполняет 78 настоящих HTTP-запросов через Jersey и `RangerEmbeddedAuthorizer`.

```sh
docker compose --profile verification run --rm --build -v .:/work --entrypoint sh oracle-image /work/oracle/experiments/group-enumeration/verify.sh
docker compose run --rm dev go test -count=1 ./internal/pdprest -run '^TestGreenplumGroupEnumeration$'
docker compose run --rm dev go test -count=1 ./internal/policystore -run '^TestGreenplum(GroupHostControls|ForEachControls)$'
docker compose run --rm dev go test -count=1 ./internal/policyevaluator -run '^TestGroupHostEnumerationCapabilityIsLazyAndLocal$'
```

Исходные 78 ответов сравниваются целиком без исключений Go. Каждый запрос повторяется после восстановления кеша. После переноса обычных циклов набор из 33 условий содержит 27 совпадений и шесть диагностик выполнения для неподдерживаемого host-поведения. Java-ожидания этих шести случаев также проверены. [Политики и 78 запросов](../../../testdata/greenplum/requestscripts/group-enumeration/http.json) · [33 условия](../../../testdata/greenplum/requestscripts/group-host-controls.json) · [Новый протокол](verification-ordinary.json) · [Исторический протокол](verification.json)

Строгий запуск этих 33 условий завершается кодом 1 и печатает шесть строк `STRICT_MISMATCH`. В каждой есть имя и ID исходной политики от `2027/2` до `2032/2`. Обычный режим проверяет точную диагностику, строгий учитывает её как несовпадение с решением Apache.

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v ./internal/policystore -run '^TestGreenplumGroupHostControls$'
```

## Первичные источники

`NativeJavaObject.getIds()` вызывает `JavaMembers.getIds()`. Он возвращает ключи HashMap с Java-методами и bean-свойствами. `MemberBox.asGetterFunction()` возвращает сырой результат getter. Поэтому `class` попадает в цикл до преобразования в JS-обёртку. `ScriptRuntime.enumValue()` читает значение только при присваивании. `ScriptRuntime.typeof()` отвергает сырой `Class`. Изменение JDK или Rhino может изменить набор и порядок членов, проверка Java-наблюдателя при таком изменении должна остановиться.

[Архив исходников Rhino 1.9.1](https://repo.maven.apache.org/maven2/org/mozilla/rhino/1.9.1/rhino-1.9.1-sources.jar) закреплён хешем в [протоколе](verification.json). Библиотеки исполнения закреплены в [Dockerfile](../../Dockerfile). Реализация Go находится в [script_group_enumeration.go](../../../internal/policyevaluator/script_group_enumeration.go), private capability и непрозрачные значения — в [object_dynamic.go](../../../internal/thirdparty/goja/object_dynamic.go), переходы цикла — в [vm.go](../../../internal/thirdparty/goja/vm.go).
