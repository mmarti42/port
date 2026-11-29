# Права на объекты Greenplum через HTTP

Источник ресурсов, прав, владельца, пользователей и времени запроса — набор `object_rights` в [GeneratedCorpus.java](../../../oracle/GeneratedCorpus.java). Из его снимка и 108 входов [ObjectRightsHttpCorpus](../../../oracle/condition/ObjectRightsHttpCorpus.java) строит 180 запросов с идентификаторами `ORH-001` … `ORH-180`. Каждый идентификатор включает операцию, тип ресурса и параметры случая. Например, `ORH-001-authorize-database-connect-reader-sample` проверяет право `connect` пользователя `reader` на `database:sample`.

| Вход | Случаев | Что зафиксировал Ranger |
| --- | ---: | --- |
| `authorize` с одним правом | 108 | Для каждой из 27 пар «тип объекта × право» проверены два пользователя и два ресурса. Получены 27 ALLOW и 81 DENY. |
| `authorize` со всеми правами одного типа | 24 | У шести типов в исходном наборе есть несколько прав. Получены 6 ALLOW и 18 DENY. |
| `authorizeMulti` для двух ресурсов | 24 | Для каждого из 12 типов один запрос от `reader` даёт PARTIAL, второй от `other` даёт DENY. В ответе сохранено решение по каждому праву каждого ресурса. |
| `permissions` | 24 | Для каждого типа есть ресурс с правами пользователя `reader` и ресурс с пустой ACL. |

[EmbeddedHttpOracle](../../../oracle/pdp/wire/EmbeddedHttpOracle.java) отправляет каждый запрос по HTTP через Jersey в Apache Ranger PDP. В [http.json](http.json) зафиксированы HTTP-статус, Content-Type и полный JSON-ответ, включая ID и версию выбранной политики там, где их возвращает Ranger. Go обрабатывает те же тела запросов сразу после установки снимка и после восстановления дискового кеша. Сравнение учитывает значения, состав полей и порядок элементов массивов. Порядок ключей JSON-объекта свободен.

Из корня репозитория можно выполнить проверку Go и общую проверку с Java.

```sh
docker compose run --rm dev go test -count=1 -v -run TestGreenplumObjectRightsHTTP ./internal/pdprest
docker compose --profile verification run --rm --build parity
```

Для отдельного воспроизведения эталона следующая команда запишет три JSON-файла в `out/object-rights-golden`. Файлы можно сравнить с сохранёнными в этой папке. Каждый запуск использует реальный Java policy engine и HTTP-сервер.

```sh
docker compose --profile verification run --rm --build -v ./out/object-rights-golden:/export --entrypoint sh parity /fixtures/object-rights-http/regenerate.sh /export
```
