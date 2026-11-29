# Ключи Map.groupBy

Из 185 запросов SELECT у 182 совпадают решения Java и Go. В исходном наборе коллекций 68 политик, включая два случая, для которых прежняя версия Go возвращала диагностику. Ещё 114 политик попарно проверяют 57 выражений. В каждой паре одно условие сравнивает возвращённое значение с результатом Rhino, второе проверяет противоположное утверждение. Java вызывает `RangerEmbeddedAuthorizer.authorize`, а Go вызывает `authz.Authorize` с представлением загруженного снимка. Оба вызова выполняются в процессе. У 182 совпадений сверяются общее решение, решение SELECT, ID политики и версия политики при разрешении. [Исходные условия](collections.json) · [Парные условия](group-key-origins.json)

Для ключей `[1, parseInt('1'), 1]` Rhino сначала складывает элементы с Java Integer и Double в отдельные группы. При переносе в итоговую JS Map обе группы имеют ключ `1`. Из-за порядка их первого появления в `Map.groupBy([10,20,30], (_,i) => [1,parseInt('1'),1][i]).get(1)` остаётся `[20]`. Для строкового результата сложения Rhino учитывает идентичность созданного ConsString. Сохранение этой строки в переменной позволяет снова обратиться к той же группе. Вызов `String(s)` или `s.valueOf()` возвращает обычную строку с теми же символами.

Три расхождения получают в строгом прогоне статус `STRICT_MISMATCH`. Одна и та же проверка длины группы в оригинальном Ranger даёт DENY или ALLOW в зависимости от того, присвоили ли числовой литерал оптимизируемой локальной переменной до ветвления или внутри него. В этих случаях Go сообщает о неизвестном представлении повторного ключа. В третьей политике ключ, созданный `String.raw`, сохраняет отдельную Java-идентичность даже в итоговой Map, и Ranger отвечает ALLOW. Go сообщает об использовании ключа Java StringBuilder. Обычный прогон проверяет текущее различие для каждого из трёх случаев. [Условия и результаты Ranger](group-key-boundaries.json) · [Проверка через Go Authorize](../../../internal/policystore/script_collections_test.go)

Проверки запускаются из корня проекта.

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v -run '^TestGreenplumCollectionPolicies$' ./internal/policystore
docker compose run --rm dev go test -count=1 -run '^TestGreenplumCollectionPolicies$' ./internal/policystore
docker compose run --rm dev go test -count=1 -run '^TestOrdinaryGojaGroupKeys$' ./internal/policyevaluator
docker compose --profile verification run --rm --build parity
```

Общий прогон вызывает `CollectionPoliciesOracle.greenplumCollectionPolicies`. Тест загружает эти политики в `RangerEmbeddedAuthorizer` и отправляет запросы по одному ресурсу на политику. [Java runner](../../../oracle/condition/CollectionPoliciesOracle.java)
