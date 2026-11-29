# Ключи Map.groupBy

Из 289 запросов SELECT совпали 278 решений. В исходном наборе 68 политик, ещё 114 попарно проверяют 57 выражений. Отдельно сохранены три первоначальных граничных случая. Новые 104 политики проверяют 52 способа вычислить ключ в зависимости от ветви и последующих присваиваний. Для каждого способа одно условие проверяет состав и порядок групп, второе проверяет противоположное утверждение. Java вызывает `RangerEmbeddedAuthorizer.authorize`, а Go вызывает `authz.Authorize` на загруженном снимке. Сверяются общее решение, решение SELECT, ID политики и версия при разрешении. [Исходные условия](collections.json) · [Парные условия](group-key-origins.json) · [Локальные числа](group-key-locals.json)

Для ключей `[1, parseInt('1'), 1]` Rhino сначала складывает элементы с Java Integer и Double в отдельные группы. При переносе в итоговую JS Map обе группы имеют ключ `1`. Из-за порядка их первого появления в `Map.groupBy([10,20,30], (_,i) => [1,parseInt('1'),1][i]).get(1)` остаётся `[20]`. Для строкового результата сложения Rhino учитывает идентичность созданного ConsString. Сохранение этой строки в переменной позволяет снова обратиться к той же группе. Вызов `String(s)` или `s.valueOf()` возвращает обычную строку с теми же символами.

Порядок присваиваний влияет на тип локальной переменной в Rhino. В `function(i){var n=1;return i===1?[1][0]:n}` на входах `[0,1,2]` ключи имеют классы `Double, Integer, Double`, и в итоговой `Map` остаётся группа `[1]`. Если написать `var n; if(i===1)n=[1][0]; else n=1; return n`, все ключи имеют класс `Integer`, и группа содержит `[0,1,2]`. Условие `g.get(1).length===3` соответственно запрещает и разрешает SELECT. Java runner отдельно проверяет классы 156 ключей. Числовой тип копии определяется в месте присваивания. [Корпус с Java-классами и группами](group-key-locals.json)

В корпусе 11 случаев получают `STRICT_MISMATCH`. Для `String.raw` Ranger сохраняет отдельную Java-идентичность ключа в итоговой `Map` и отвечает ALLOW. Go возвращает диагностику Java StringBuilder. Ещё пять форм числового callback проверены дважды, по прямому и обратному утверждению. Среди них цикл, условие с константой `false`, директива `use strict` и два варианта вложенной функции. Здесь Ranger выносит решение, а Go сообщает о неизвестном классе повторного числового ключа. В обычном запуске проверяется конкретная диагностика, в строгом каждый случай виден как расхождение. [Исходные граничные условия](group-key-boundaries.json) · [Ключи, состав групп и границы](group-key-locals.json) · [Проверка через Go Authorize](../../../internal/policystore/script_collections_test.go)

Проверки запускаются из корня проекта.

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v -run '^TestGreenplumCollectionPolicies$' ./internal/policystore
docker compose run --rm dev go test -count=1 -run '^TestGreenplumCollectionPolicies$' ./internal/policystore
docker compose run --rm dev go test -count=1 -run '^TestOrdinaryGojaGroupKeys$' ./internal/policyevaluator
docker compose run --rm dev go test -count=1 -run '^TestRhinoNumericLocalClasses$' ./internal/policyevaluator
docker compose --profile verification run --rm --build parity
```

Общий прогон вызывает `CollectionPoliciesOracle.greenplumCollectionPolicies`. Тест загружает эти политики в `RangerEmbeddedAuthorizer` и отправляет запросы по одному ресурсу на политику. [Java runner](../../../oracle/condition/CollectionPoliciesOracle.java)
