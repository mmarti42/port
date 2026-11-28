# Имена ресурсов и пути в Greenplum

В политике с именем базы `g?x` шаблонный знак `?` занимает одну кодовую единицу Java UTF-16. Поэтому SELECT разрешён для `gzx`. Для `g😀x` тот же шаблон возвращает DENY, а двухпозиционный шаблон `h??x` разрешает SELECT для `h😀x`. Сочетание `*?` имеет семантику Apache Commons IO 2.17.0. Например, `p*?q` подходит к `pQq`, а для `pQQq` возвращается DENY. [Снимок Greenplum](policies.json) · [Полные HTTP-ответы](http.json)

Общий корпус вызывает настоящий Jersey, RangerEmbeddedAuthorizer и release-движок. В нём 32 запроса authorize, 32 запроса permissions и два authorizeMulti. Проверяются права по каждому ресурсу, общий результат группы, идентификаторы и версии политик, маска колонок, фильтр строк и ошибка для слишком короткого имени. В RRN `table:db\/east/shared\/archive/orders/2026` значения базы и схемы содержат экранированные слеши, а последний компонент содержит обычный слеш. Для двух дополнительных ресурсов в определении сервиса настроен RangerPathResourceMatcher с разделителями `/` и `.`. Для второго ресурса опция `wildCard=false` делает звёздочку в имени литералом. Go проверяет полное тело, HTTP-статус и тип ответа после установки снимка и после восстановления кеша. [Сравнение в Go](../../../internal/pdprest/resource_paths_test.go)

Ещё 39 270 результатов сверяются непосредственно с `FilenameUtils.wildcardMatch` закреплённой версии Commons IO. Корпус включает обе настройки регистра, повторяющиеся звёздочки, соседние `*?`, supplementary-символы и одиночные кодовые единицы UTF-16. [Входы и SHA-256 результатов](filename-patterns.json) · [Java-проверка](../../../oracle/resource-paths/FilenamePatternOracle.java) · [Go-проверка](../../../internal/policyevaluator/filename_pattern_test.go) · [Исходники Commons IO 2.17.0](https://repo.maven.apache.org/maven2/commons-io/commons-io/2.17.0/commons-io-2.17.0-sources.jar)

Для `location:/archive` отдельно переданы публичные значения `nameMatchScope` — SELF, SELF_OR_ANY_CHILD и SELF_OR_ANY_DESCENDANT. Во всех трёх случаях для родительского пути получен DENY, а `/permissions` вернул переданное значение. Для `location:/archive/ready/child` рекурсивная политика разрешила SELECT.

Четыре исходных класса Apache проверяются отдельно. `TestPathResourceTrie` сверяет кандидатные наборы Java-индекса для SELF, SELF_OR_CHILD и SELF_OR_PREFIX. Публичный RangerAuthzPlugin не передаёт два последних режима сопоставления отдельного элемента. `TestPolicyEngineComparison` сравнивает внутренние структуры репозиториев и обработчиков тегов. `TestRangerAuthContext` наблюдает регистрацию двух Java-объектов обогащения в Hive. `TestCacheMap` упражняет ограниченный Java-кеш и пишет в лог при неожиданном значении без JUnit-утверждения. [Исходники и контрольные суммы fixtures](../../../oracle/resource-paths/sources.sha256) · [Сценарий запуска](../../../oracle/resource-paths/verify)

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity /oracle/resource-paths/verify
docker compose run --rm dev go test -count=1 ./internal/policyevaluator ./internal/pdprest -run 'TestFilenamePatternsAgainstCommonsIO|TestGreenplumResourcePaths'
```
