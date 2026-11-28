# HTTP-контракт

Три метода принимают POST с `Content-Type: application/json`. Порядок JSON-полей незначим. Заголовок `X-Request-Id` возвращается в ответе. При его отсутствии создаётся UUID. Поле `requestId` в JSON — отдельный идентификатор самой проверки.

## Идентификатор проверки в JSON

Ответы `/authorize` и `/authorizeMulti` со статусом 200 возвращают непустой `requestId` на верхнем уровне. Это относится и к решению DENY. Отсутствующее поле, `null` и пустая строка пропускаются. Вложенные результаты Multi не повторяют идентификатор. `/permissions` его не возвращает. В теле ошибки проверки или делегирования этого поля нет. Заголовок `X-Request-Id` продолжает служить идентификатором HTTP-вызова.

JSON-строка идентификатора сохраняет значения UTF-16. Например, `"requestId":"\uD800"` отличается от `"requestId":"\uFFFD"`. Написание escape и буквальный символ в JSON могут различаться при одинаковом значении.

Ключ `requestId` учитывает регистр. Повторные вхождения обрабатываются в порядке JSON. Объект или массив вызывает 400 даже перед более поздним строковым значением. [Проверенные запросы](../../testdata/apache/pdp/http-request-ids.json) содержат успешные ответы, отказы и ошибки binding.

## Авторизация одного доступа

Если скрипт пытается перечислить Java-объект, например через `for each (var g in ctx.getUserGroups())`, Go сообщает об ошибке при выполнении запроса. Через HTTP в проверенном случае получен статус 500 с кодом `INTERNAL_SERVER_ERROR`. Обычный цикл по массиву JS и проверка через `ctx.isInGroup('staff')` дали HTTP 200. [Примеры и результаты](../../testdata/greenplum/requestscripts/foreach-controls.md)

Когда применимая политика обращается к встроенному JavaScript `eval`, `/authorize` возвращает HTTP 200 с решением `DENY`. Причина `JavaScript eval is disabled` доступна в `reason` и у отклонённого права в `permissions.<право>.access.reason`. Рядом в `access.policy` передаются ID и версия политики. В `/authorizeMulti` проверяйте `reason` у конкретного доступа. В `/permissions` причину можно получить в записи соответствующего субъекта и права. [Область запрета и пример политики](policies.md#запрет-javascript-eval)

Поля `user.name`, `user.groups` и `user.roles` сохраняют исходные кодовые единицы UTF-16 из тела запроса. Например, имена `"n\ud800"` и `"n\ufffd"` могут получить разные решения. Имена субъектов в ответе `/permissions` также сохраняют различия. Для проверки передавайте файл через `curl --data-binary @request.json` и сохраняйте исходное тело ответа: терминал может показать одинаковый знак для двух разных имён. [Полные HTTP-запросы, ответы и настройки](../../testdata/greenplum/requestprocessor/utf16_principals/) · [Скриптовый пример ALLOW/DENY](policies.md#одиночная-кодовая-единица-в-имени)

Метод `POST /authz/v1/authorize` принимает следующий запрос.

```json
{
  "requestId":"orders-read",
  "user":{"name":"alice"},
  "access":{"resource":{"name":"table:analytics/public/orders"},"permissions":["select"]},
  "context":{"serviceName":"gpdb_dev"}
}
```

Ответ имеет следующий вид.

```json
{
  "requestId":"orders-read","decision":"ALLOW",
  "permissions":{"select":{"permission":"select","access":{"decision":"ALLOW","policy":{"id":101,"version":7}}}}
}
```

`resource.name` задаёт Ranger resource name и состоит из типа, двоеточия и значений по шаблону иерархии. Для тестового сервиса `table:analytics/public/orders` содержит базу, схему и таблицу. Передавайте полное имя ресурса.

`resource.subResources` задаёт дочерние ресурсы, например `column:id`. `nameMatchScope` принимает штатные значения `SELF`, `SELF_OR_ANY_CHILD`, `SELF_OR_ANY_DESCENDANT`. Сочетания с явными дочерними ресурсами проверяются Ranger. Шаблон дочернего ресурса не заменяет полное имя верхнего ресурса.

## Несколько доступов

Метод `POST /authz/v1/authorizeMulti` принимает список `accesses`.

```json
{
  "user":{"name":"alice"},
  "accesses":[
    {"resource":{"name":"table:analytics/public/orders"},"permissions":["select"]},
    {"resource":{"name":"table:archive/public/orders"},"permissions":["select"]}
  ],
  "context":{"serviceName":"gpdb_dev"}
}
```

Итог примера — `PARTIAL`, результаты внутри `accesses` — `ALLOW` и `DENY`. Версии политик, ролей и назначений зафиксированы на весь вызов.

При включённом преобразовании имён препроцессор вызывается снова для каждого permission и дочернего ресурса одного access. Правило с добавлением `x` превращает `reader` сначала в `xreader`, затем в `xxreader`. В [проверенном сценарии](../../testdata/greenplum/requestprocessor/continued_principals.json) для `database:first` право `select` разрешено политикой `291100/3`, следующий `update` получает DENY. Общий результат также DENY. Уже преобразованные группы и найденные роли продолжают участвовать в проверках. Новый access внутри Multi начинает с исходной identity.

```sh
docker compose run --rm dev go test ./internal/authz -run TestContinuedGreenplumPrincipal -count=1
```

## ACL ресурса

Метод `POST /authz/v1/permissions` принимает ресурс и контекст.

```json
{"resource":{"name":"table:analytics/public/orders"},"context":{"serviceName":"gpdb_dev"}}
```

Вызывающий пользователь должен быть делегатом сервиса. Ответ содержит `resource` и непустые карты `users`, `groups`, `roles`, например права `alice` на `select` и `insert`. Запрос читает ACL ресурса. [Семантика условных прав и ролей](policies.md)

## Аутентификация и делегирование

В демонстрационном Compose принимается `X-Remote-User` от loopback. Для сервера за прокси `-trusted-proxy` задаёт CIDR фактических TCP-пиров. Прокси формирует подтверждённый заголовок. Прямые Kerberos и JWT описаны в [эксплуатации](operations.md).

Делегирование требуется, если `user.name` отличается от подтверждённого вызывающего имени или присланы непустые наборы групп, ролей, атрибутов пользователя или ресурса. Поэтому совпадение имён не даёт права подставлять любые группы.

`groups:[null]` остаётся присланным непустым набором и требует делегирования. Null-элемент не становится пустым именем группы. `groups:[""]` имеет отдельную семантику и может совпасть с политикой для группы `""`. При преобразовании регистра групп без mapper строковый элемент, включая пустую строку, даёт ошибку, а null-элемент пропускается. [Профили проверки](../../testdata/greenplum/requestprocessor/principal_mapping.json)

`-delegates` принимает список имён для сервиса. `-default-delegates` добавляет wildcard-делегатов ко всем сервисам. Делегат может представить доверенный запрос авторизатору. Обычные права на таблицы определяют политики доступа.

## Контекст и присутствие полей

| Поле | Поведение |
|---|---|
| `serviceName` | Обычно задаётся явно и совпадает с `-service` |
| `serviceType` | Одного `greenplum` достаточно только с `-default-service-for-type` |
| `accessTime` | Миллисекунды Unix. Отсутствие и значения ≤0 приводят к текущему времени до решения |
| `clientIpAddress` | Явно пустая строка сохраняется и отличается от отсутствия |
| `forwardedIpAddresses` | Используется только при включённом `-use-forwarded-ip` и подходящем доверии |
| `additionalInfo` | Данные контекста. Не позволяют выставить внутреннюю отметку preprocessing |

Клиент передаёт время явно для воспроизводимых проверок расписаний. Правила выбора forwarded IP и преобразования email находятся в [операционном руководстве](operations.md).

`null` элементы массивов сохраняют своё значение. Запрос с `permissions:[null]` в эталонном Java доходит до оценки. Затем сериализация null-ключа даёт HTTP 400 `text/plain`. Пустая строка права имеет собственную семантику. `accesses:[null]` возвращает `AUTHZ-400-00-004`. `/permissions` сохраняет null-элемент `subResources` в эхе ресурса. Эти случаи закреплены [реальными HTTP-наблюдениями](../../testdata/apache/pdp/http-corners.json).

## Статусы и наблюдение

| Ответ | Значение |
|---|---|
| 200 с `ALLOW`, `DENY`, `NOT_DETERMINED` или `PARTIAL` | Метод оценил запрос. HTTP 200 не означает разрешение |
| 400 JSON | Ошибка проверки запроса Ranger |
| 400 `text/plain` | Ошибка JSON binding/serialization, включая некоторые null-элементы |
| 401 | Аутентификация не завершена или имя не принято |
| 403 | Не хватает права на делегирование |
| 404/405/406/415 | Маршрут, метод или согласование MIME не подходят |
| 500 | Внутренняя ошибка оценки |
| 503 | Ещё нет принятого снимка после холодного старта/удаления сервиса |

`GET /health/live`, `/health/ready`, `/metrics` не требуют прохождения фильтра `/authz`. Счётчики учитывают вызовы, дошедшие до метода REST после JSON binding. Обычный `DENY` с HTTP 200 — успешный вызов. Ошибка сериализации после возврата метода может дать клиенту 400 при увеличении success-счётчика. Число разрешённых доступов нужно определять по решениям.

## WADL и MIME

`GET /authz/application.wadl` возвращает описание всех методов, `?detail=true` включает методы Jersey. `OPTIONS` отдельного метода с `Accept: application/vnd.sun.wadl+xml` описывает только его. Эти адреса проходят тот же фильтр аутентификации `/authz`.

Базовый MIME POST — `application/json`. Поддержаны параметры Content-Type и обычные Accept wildcard. Для клиента задавайте явный JSON. Особенности Jersey, включая `q=0`, завершающие JSON-значения и реакцию на `application/*+json`, закреплены в [полном корпусе HTTP](../../testdata/apache/pdp/http-protocol.json).
