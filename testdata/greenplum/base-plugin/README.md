# Загрузка четырёх снимков и проверка прав Greenplum

JUnit-метод `TestRangerBasePlugin.testBasePluginHive` из Apache Ranger 2.9.0 загружает политики, теги, роли и UserStore. Все пять исходных файлов находятся в `testdata/apache/plugin/`. Хеши исходных файлов приведены в `oracle/upstream-fixtures.sha256`, хеш класса — в `oracle/pdp/sources.sha256`.

В проекции Greenplum исходная база Hive становится схемой в базе `warehouse`. Названия пяти проверяемых таблиц, зон, тегов, пользователей и ID политик сохранены. Например, для `table:warehouse/sales/prospects` пользователь `res-user` получает `select` по политике 100, `tag-user` — по тегу SALES и политике 200, а для `no-user` возвращается DENY с ID −1. Ответ `permissions` перечисляет обоих получателей права и обе политики. У исходных политик отсутствует версия, и поле `version` пропускается в ответе.

* Исходный JUnit проверяет 15 результатов ACCESS и пять ACL. Нативный тест читает ожидаемые значения непосредственно из того же файла. Для ACCESS он сверяет решение, определённость, аудит и ID политики. Для ACL сверяет пользователей и все их права, результат, `isFinal` и ID политики. Внутренний флаг Java `isAuditedDetermined` проверяет исходный JUnit. HTTP API не выводит флаги аудита или `isFinal`.
* В исходном Ranger UserStore все карты пусты, а роль `role-1` отсутствует в исходных политиках. Четыре дополнительных запроса к таблице `checks.clearance` проверяют эффект обоих снимков. Политика 301 версии 2 требует членства в `role-1` и значения `internal` атрибута `clearance`. Для `user-1` Java возвращает ALLOW. У `user-2` есть роль и другое значение атрибута, у `nonmember` — подходящий атрибут без роли, и оба получают DENY. При перечислении прав та же условная запись роли отражается как DENY с ID 301 и версией 2.
* Эталон полных ответов в `http.json` получен через RangerEmbeddedAuthorizer, Jersey и Tomcat. Проверка сопоставляет статус, Content-Type и все поля JSON для 18 запросов `authorize` и шести `permissions`. Go повторяет 24 запроса после загрузки файлов и после восстановления из своего кеша.

Из корня проекта запустите обе проверки.

```sh
docker compose run --rm dev go test -count=1 -run TestGreenplumBasePlugin -v ./internal/pdprest
docker compose --profile verification run --rm --build parity
```
