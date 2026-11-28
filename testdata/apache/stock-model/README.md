# Модель сервиса, назначения тегов и обновление политик

В Docker выполняются 38 методов четырёх неизменённых классов Apache Ranger 2.9.0. Перед запуском проверяются контрольные суммы Java-исходников, двух определений сервиса и исходного JSON нормализации. [Версия Apache](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e) · [Исходники](../../../oracle/stock-model/sources.sha256) · [Входные файлы](../../../oracle/stock-model/fixtures.sha256)

| Исходный класс | Методы | Что Go сверяет с Java |
| --- | ---: | --- |
| `TestRangerServiceDefHelper` | 9 | Семь шаблонов имени ресурса в исходных определениях Hive и S3. Ещё штатный Java-тест проверяет граф и кеш иерархии. |
| `ServiceDefUtilTest` | 7 | Имена и порядок implied grants после нормализации в разделах access, marker, data mask и row filter. Штатный Java-тест также проверяет добавление обработчика UserStore при наличии ссылок на атрибуты. |
| `TestServiceTags` | 9 | Эффективные типы и атрибуты тегов для четырёх ресурсов Greenplum после повторных назначений. В исходном Java-тесте дополнительно проверяется ID сохранённого экземпляра тега. |
| `TestPolicyRefresher` | 13 | Версию активной политики после каждого из шести событий. Штатный Java-тест также проверяет потоки, очередь и параллельные обращения. |

В [сценарии опросов](refresh.json) получены версии `4, 4, 4, 5, 5, 5` при первоначальной загрузке, отсутствии изменений, ошибке Admin, обновлении, перезапуске и повторном ответе без изменений. При перезапуске с недоступным Admin Java отправляет `lastKnownVersion=-1` до чтения кеша. Go сначала восстанавливает кеш и передаёт `lastKnownVersion=5`. Оба публикуют версию 5. [Java-проверка обновления](../../../oracle/stock-model/StockRefreshOracle.java) · [Java-проверка модели](../../../oracle/stock-model/StockModelOracle.java) · [Ожидаемые значения](model-observations.json)

Команды запускаются из корня проекта.

```sh
docker compose --profile verification run --rm --build --entrypoint sh parity /oracle/stock-model/verify
docker compose run --rm dev go test -count=1 ./internal/policystore ./internal/refresher -run TestStock
docker compose --profile verification run --rm --build parity
```
