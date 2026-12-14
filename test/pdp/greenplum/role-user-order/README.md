# Общий email у участников ролей Greenplum

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

Штатный `RangerMultiSourceUserStoreRetriever` извлекает атрибут `_emailAddress` из имени роли. В шести снимках ниже два пользователя получают один адрес `shared@lab.test`. Четыре политики разрешают `select` на отдельные базы пользователям `Aa`, `BB`, `other` и `shared`. Ответ HTTP на этот адрес показывает, кому Ranger назначил его при авторизации. [Снимки ролей и настройки источника](profiles.json), [политики](../file-user-order/policies.json), [20 запросов](../file-user-order/cases.json).

| Участники и порядок | Владелец email при загрузке | При перезапуске |
| --- | --- | --- |
| Одна роль, `Aa, BB` | `Aa` | `Aa` |
| Одна роль, `BB, Aa` | `BB` | `BB` |
| Одна роль, `Aa, BB, Aa` | `Aa` | `Aa` |
| Одна роль, `BB, Aa, BB` | `BB` | `BB` |
| Email-роль включает `green_readers` и `green_writers`, в них входят `Aa` и `other` | `other` | `other` |
| Тот же снимок с обратным порядком записей ролей и вложенных ролей | `other` | `other` |

На Apache Ranger 2.9.0 штатный `RangerAdminRESTClient` получает политики и роли по HTTP от локального источника. Tomcat и Jersey публикуют `RangerPdpApplication` с `RangerEmbeddedAuthorizer`. Для проверки перезапуска эталон закрывает первый authorizer, проверяет на диске созданный им `*_userstore.json` и запускает второй с тем же каталогом кеша. Источник отдаёт роли с HTTP 200 и до, и после перезапуска. Каждый экземпляр запросил `/service/roles/download/gpdb_dev` дважды. [Код HTTP-эталона](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/experiments/http-string-identity/product-email/RoleUserOrderHttp.java).

Все 240 ответов Ranger имели статус 200. На каждой фазе получено 18 ALLOW и 102 DENY. Строгий тест Go проверяет статус, Content-Type и всё JSON-тело, включая идентификатор политики. На версии `fc0c3e6` совпали 192 из 240 ответов. Оставшиеся 48 запросов с общим email вернули HTTP 500 вместо 12 ALLOW и 36 DENY. С восстановлением порядка пользователей из источника ролей воспроизведены 240 из 240 ответов. [Эталонные ответы Ranger](java-http.json), [проверка Go](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/pdprest/role_user_order_test.go).

Запустить Go из корня репозитория

```sh
docker compose run --rm dev go test -count=1 -v ./internal/pdprest -run '^TestRoleEmailOrderThroughEmbeddedHTTP$'
```

Сверить опубликованный эталон с новым запуском Ranger. Результат доступен в `out/email-product/role-user-order.json`.

```sh
docker compose -f oracle/experiments/http-string-identity/product-email/compose.yaml run --rm --build role-user-order
```

Для отдельной записи наблюдений используйте ту же команду с аргументами `role-user-order record` после имени службы. Обе команды пишут в каталог результатов. На поведение после рестарта с недоступным источником и на другие сочетания участников в нескольких ролях этот корпус не даёт ответа.
