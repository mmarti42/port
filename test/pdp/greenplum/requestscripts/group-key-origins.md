# Ключи Map.groupBy

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

В строгом режиме совпали 405 из 405 запросов SELECT. Из них 68 исходных политик проверяют коллекции, 114 попарно проверяют происхождение ключей, три воспроизводят первоначальные граничные случаи. Для каждой из 86 числовых функций проверены состав и порядок групп и противоположное утверждение (172 решения). Ещё 48 решений используют ключи `String.raw`. Java вызывает `RangerEmbeddedAuthorizer.authorize`, Go вызывает `authz.Authorize` на загруженном снимке. Сверяются общее решение, решение SELECT и ID политики, при разрешении также её версия. [Исходные условия](collections.json) · [Парные условия](group-key-origins.json) · [Локальные числа](group-key-locals.json) · [Ключи String.raw](group-key-raw.json)

Для ключей `[1, parseInt('1'), 1]` Rhino сначала складывает элементы с Java Integer и Double в отдельные группы. При переносе в итоговую JS Map обе группы имеют ключ `1`. Из-за порядка их первого появления в `Map.groupBy([10,20,30], (_,i) => [1,parseInt('1'),1][i]).get(1)` остаётся `[20]`. Для строкового результата сложения Rhino учитывает идентичность созданного ConsString. Сохранение этой строки в переменной позволяет снова обратиться к той же группе. Вызов `String(s)` или `s.valueOf()` возвращает обычную строку с теми же символами.

Порядок присваиваний влияет на тип локальной переменной в Rhino. В `function(i){var n=1;return i===1?[1][0]:n}` на входах `[0,1,2]` ключи имеют классы `Double, Integer, Double`, и в итоговой `Map` остаётся группа `[1]`. Если написать `var n; if(i===1)n=[1][0]; else n=1; return n`, все ключи имеют класс `Integer`, и группа содержит `[0,1,2]`. Условие `g.get(1).length===3` соответственно запрещает и разрешает SELECT. Java runner отдельно проверяет классы 258 числовых ключей. Числовой тип копии определяется в месте присваивания. [Корпус с Java-классами и группами](group-key-locals.json)

Вложенная функция, доступ к `arguments` и собственная директива `use strict` могут изменить Java-класс локального числа. Rhino удаляет заведомо мёртвую ветвь `if(false)` до анализа присваиваний, а в счётном цикле учитывает определения из тела даже при нуле итераций. Корпус включает вложенные функции с замыканием и без, счётные циклы, копии переменных, обычные и стрелочные функции. Для непроверенных форм потока управления класс повторного числового ключа может остаться неизвестным, в этом случае PDP сообщает об ошибке. [Числовые условия и классы ключей](group-key-locals.json)

Результат `String.raw` с одним или несколькими фрагментами сохраняет в Rhino идентичность Java StringBuilder. Вызовы `String.raw({raw:['ba']})` по отдельности создают разные ключи. Повторное использование одного результата находит тот же элемент, а обычное сравнение `===` проверяет содержимое строки. Для `String.raw({raw:[]})` Rhino возвращает обычную пустую строку. В Go идентичность сохраняется внутри операции и при последующем доступе к итоговой Map или Set. Совпадения зависимых от JVM 32-битных хешей разных Java-объектов этот тестовый корпус не измеряет. [Проверки String.raw](group-key-raw.json) · [Первоначальные граничные условия](group-key-boundaries.json) · [Проверка через Go Authorize](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/policystore/script_collections_test.go)

Проверки запускаются из корня проекта.

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v -run '^TestGreenplumCollectionPolicies$' ./internal/policystore
docker compose run --rm dev go test -count=1 -run '^TestGreenplumCollectionPolicies$' ./internal/policystore
docker compose run --rm dev go test -count=1 -run '^TestOrdinaryGojaGroupKeys$' ./internal/policyevaluator
docker compose run --rm dev go test -count=1 -run '^TestRhinoNumericLocalClasses$' ./internal/policyevaluator
docker compose --profile verification run --rm --build parity
```

Общий прогон вызывает `CollectionPoliciesOracle.greenplumCollectionPolicies`. Тест загружает эти политики в `RangerEmbeddedAuthorizer` и отправляет запросы по одному ресурсу на политику. [Java runner](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/condition/CollectionPoliciesOracle.java)
