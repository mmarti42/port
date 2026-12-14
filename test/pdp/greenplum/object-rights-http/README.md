# Права на объекты Greenplum через HTTP

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

Для своего скачанного определения используйте [локальный serviceDef-корпус](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/docs/users/service-definition.md). Он переиспользует этот projector и настоящий HTTP Ranger, создавая отдельные политики из переданных имён, иерархий и явной матрицы прав.

Источник ресурсов, прав, владельца, пользователей и времени запроса — набор `object_rights` в [GeneratedCorpus.java](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/GeneratedCorpus.java). Из его снимка и 108 входов [ObjectRightsHttpCorpus](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/condition/ObjectRightsHttpCorpus.java) строит 180 запросов с идентификаторами `ORH-001` … `ORH-180`. Каждый идентификатор включает операцию, тип ресурса и параметры случая. Например, `ORH-001-authorize-database-connect-reader-sample` проверяет право `connect` пользователя `reader` на `database:sample`.

| Вход | Случаев | Что зафиксировал Ranger |
| --- | ---: | --- |
| `authorize` с одним правом | 108 | Для каждой из 27 пар «тип объекта × право» проверены два пользователя и два ресурса. Получены 27 ALLOW и 81 DENY. |
| `authorize` со всеми правами одного типа | 24 | У шести типов в исходном наборе есть несколько прав. Получены 6 ALLOW и 18 DENY. |
| `authorizeMulti` для двух ресурсов | 24 | Для каждого из 12 типов один запрос от `reader` даёт PARTIAL, второй от `other` даёт DENY. В ответе сохранено решение по каждому праву каждого ресурса. |
| `permissions` | 24 | Для каждого типа есть ресурс с правами пользователя `reader` и ресурс с пустой ACL. |

[EmbeddedHttpOracle](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/pdp/wire/EmbeddedHttpOracle.java) отправляет каждый запрос по HTTP через Jersey в Apache Ranger PDP. В [http.json](http.json) зафиксированы HTTP-статус, Content-Type и полный JSON-ответ, включая ID и версию выбранной политики там, где их возвращает Ranger. Go обрабатывает те же тела запросов сразу после установки снимка и после восстановления дискового кеша. Сравнение учитывает значения, состав полей и порядок элементов массивов. Порядок ключей JSON-объекта свободен.

Из корня репозитория можно выполнить проверку Go и общую проверку с Java.

```sh
docker compose run --rm dev go test -count=1 -v -run TestGreenplumObjectRightsHTTP ./internal/pdprest
docker compose --profile verification run --rm --build parity
```

Для отдельного воспроизведения эталона следующая команда запишет три JSON-файла в `out/object-rights-golden`. Файлы можно сравнить с сохранёнными в этой папке. Каждый запуск использует реальный Java policy engine и HTTP-сервер.

```sh
docker compose --profile verification run --rm --build -v ./out/object-rights-golden:/export --entrypoint sh parity /fixtures/object-rights-http/regenerate.sh /export
```

## Одна политика на одно право

Профиль `isolated` создаёт 27 политик для 27 ресурсов. Каждая политика выдаёт пользователю `reader` одно право. Семейства, разрешённые для семейства права, родительские ресурсы, субъекты и время берутся из того же `GeneratedCorpus`. Права того же семейства проверяются отдельно друг от друга. Для каждого входа генератор меняет пользователя (`reader` или `other`) и конкретный ресурс. В шести семействах с несколькими правами соседний объект защищает следующая политика этого семейства. В остальных шести семействах для соседнего имени нет подходящей политики. [Снимок политик](isolated/policies.json) · [HTTP-входы и полные ответы](isolated/http.json)

| Вызов | Случаев | Что проверяется |
|---|---:|---|
| `authorize`, одно право | 388 | Для каждой из 27 политик перебираются все права её семейства на обоих ресурсах для обоих пользователей. Java вернула 48 ALLOW и 340 DENY. |
| `authorize`, несколько прав | 84 | Когда у семейства несколько прав, один запрос содержит их все. Сверяются общий результат и каждый элемент ответа. |
| `authorizeMulti` | 54 | Один запрос пользователя охватывает оба ресурса и все права семейства. |
| `permissions` | 54 | Сверяется полный ACL каждого ресурса, включая имена субъектов, права и ссылки на политики. |

Например, в `SGR-053` пользователь `reader` получает SELECT на таблицу `only_table_select` по политике 7305. На соседней `only_table_insert` тот же запрос получает DENY (`SGR-054`). Для INSERT решения меняются местами. Запрос `SGR-058` указывает политику 7306. Так проверяются независимо тип права, ресурс и выбранная политика.

Профиль `implied` использует отдельное тестовое определение сервиса. В нём заданы три искусственных права. `example_manage` подразумевает `example_read`, а `example_other` независимо. Эти имена введены в тестовом определении сервиса для проверки настройки `impliedGrants`. Политика 7400 явно выдаёт `example_manage` на одной таблице. Java разрешает `example_read` с теми же ID 7400 и версией 7403 и возвращает оба права в ACL. Политика 7401 выдаёт на другой таблице только `example_read`, запрос `example_manage` там получает DENY. В профиле 24 одиночных проверки, восемь многоправовых, четыре пакетных и четыре ACL. [Тестовая serviceDef](implied/policies.json) · [40 HTTP-входов и ответов Ranger](implied/http.json)

Оба профиля передают POST-запросы в Jersey и `RangerEmbeddedAuthorizer` через loopback HTTP. Go пропускает те же тела через HTTP-обработчик после установки и после восстановления кеша. Сверяются статус, Content-Type и полный JSON, включая отсутствие полей и порядок элементов массивов. Для 620 эталонов выполняются 1 240 проверок Go. Тела ответов записывает Java runner.

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v -run '^TestGreenplumSingleObjectGrantsHTTP$' ./internal/pdprest
docker compose --profile verification run --rm --build -v ./out/isolated-golden:/export --entrypoint sh parity /fixtures/object-rights-http/regenerate.sh /export isolated
docker compose --profile verification run --rm --build -v ./out/implied-golden:/export --entrypoint sh parity /fixtures/object-rights-http/regenerate.sh /export implied
```
