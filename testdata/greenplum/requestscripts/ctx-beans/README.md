# Свойства контекста Ranger в условиях Greenplum

В условии можно читать `ctx.user`, `ctx.action`, `ctx.sessionId`, `ctx.clientIPAddress`, `ctx.resource` и `ctx.userGroups`. Rhino отображает эти свойства на одноимённые JavaBean-геттеры. Например, `ctx.action` вызывает `getAction()`, а `ctx['userGroups']` вызывает `getUserGroups()`. Возвращаемые строки допускают методы Java, в том числе `.equals()` и `.length()`. Последний считает кодовые единицы UTF-16. Набор групп допускает `.contains('staff')`.

Через HTTP у отсутствующих действия и адреса результат равен `null`. Явно переданная пустая строка остаётся строкой. На обычной проверке `SELECT` по базе данных в данном корпусе `ctx.resource` и `ctx.sessionId` равны `null`. Указание `additionalInfo.sessionId` не заполняет поле сессии. В нативном запросе приложение может задать поле сессии и текущий ресурс. Пустой идентификатор сессии отличается от отсутствующего, а строковая форма текущего ресурса следует порядку определения ресурсов сервиса.

Операция `typeof` возвращает `"function"` для перечисленных геттеров, а также для `getClientType`, `getRequestData`, `getRequestContextAttribute`, `getResult`, `getAccessTime`, `getResourceZone`, `getResourceZones` и `getUserRoles`. Локальный параметр функции с именем `ctx` подчиняется обычным правилам JavaScript.

[HTTP-входы](inputs.json) задают 66 условий и пять вариантов запроса. Замороженные ответы получены через `/authz/v1/authorize` штатного Ranger PDP. При проверке Ranger сначала получает политики из тестового Ranger Admin, затем перезапускается с дисковым кешем. Go проверяет каждый ответ, включая ID и версию политики, при установке и при восстановлении. [Нативные входы](native.json) добавляют 32 сравнения для отсутствующих и явно заданных полей сессии и ресурса. Обе серии охватывают символ вне базовой плоскости и одиночную суррогатную единицу.

```sh
docker compose run --rm dev go test -count=1 ./internal/pdprest ./internal/policyevaluator -run 'ContextBean'
```
