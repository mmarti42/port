# Ranger PDP на Go для Greenplum 6

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

Объём переноса определяется конструкциями политики и точками проверки SQL-привилегий. В репозитории доступны [матрица покрытия Greenplum 6](docs/GREENPLUM-6-COVERAGE.md) и [реестр исходников Ranger с контрольными суммами](docs/RANGER-2.9.0-INVENTORY.tsv).

## Разработка в Docker

```sh
docker compose run --rm dev
```

Команда запускает Go-тесты. Каталог проекта монтируется в `/src`, кеши компиляции и модулей находятся в Docker volumes.

## Проверка запроса Greenplum по локальному снимку

Из корня репозитория эту команду можно выполнить в PowerShell или в shell Linux.

```sh
echo '{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}' | docker compose --profile tools run --rm -T --build check-access -service gpdb_dev -policies /data/testdata/greenplum/greenplum_access.json
```

Для этого запроса результат содержит `isAllowed: true`, `isAudited: true`, `policyId: 101` и `policyVersion: 7`. С `"accessType":"insert"` та же политика возвращает `isAllowed: false`. Образ `check-access` содержит статический Go-бинарник. Решение выдаётся в stdout одним JSON-объектом, ошибка чтения или оценки даёт ненулевой код выхода.

Для своей выгрузки положите файл `ServicePolicies` в каталог проекта и передайте его путь относительно `/data`. Имя в `-service` должно совпадать с `serviceName` в JSON. Флаг `-roles` принимает путь к выгрузке `RangerRoles`. В примере используется тестовая модель сервиса с тремя уровнями ресурсов.

Если в `ServicePolicies.tagPolicies` заданы политики, передайте полный снимок назначений через `-tags /data/tags.json`. Пустой снимок с именем сервиса означает отсутствие назначений. При последующих обновлениях HTTP 304 сохраняет установленный снимок. Для проверки срока действия задайте `accessTime` в запросе. В сценариях `EXPIRES_ON` запрет уже действует в момент истечения срока.

Для скриптовых условий офлайн-команда проверяет поддерживаемые выражения при установке снимка. Доступны проверки пользователя, группы и роли, логические операции и методы результата, например `IS_IN_ROLE('fin-admin') && IS_IN_GROUP('analysts')`. Для проверки членства в роли нужен снимок ролей. При неподдерживаемом выражении диагностика указывает условие.

## Сравнение с Java

```sh
docker compose --profile verification run --rm --build parity
```

Команда собирает оба движка и запускает оригинальные JUnit-методы `testPolicyEngine_PolicyPriority`, `testPolicyEngine_with_roles` и `testPolicyEngin_policyWithAdditionalResources`. Копия того же класса записывает фактические решения Java, в том числе для запросов Greenplum из `testdata/greenplum/`. Библиотеки движка взяты из официального образа Apache Ranger 2.9.0. Для условий Java использует Rhino, Go — goja. Для запуска достаточно Docker с Compose.

Для каждого запроса сравниваются `isAccessDetermined`, `isAllowed`, `isAudited`, `policyId` и `policyVersion`, включая `null`. При расхождении команда выводит имя сценария, поле и оба значения и завершается с ошибкой. Обмен идёт через JSON внутри одноразового контейнера.

## Навигация по исходным классам

| Java в Apache Ranger | Go в этом репозитории | Назначение |
|---|---|---|
| `RangerPolicy` и вложенные модели | `internal/model.Policy` | Политики и записи доступа |
| `RangerServiceDef` | `internal/model.ServiceDef` | Иерархии ресурсов и виды доступа |
| `RangerAccessRequestImpl`, `RangerAccessResult` | `internal/model.AccessRequest`, `internal/model.AccessResult` | Вход и выход движка |
| `RangerPolicyEngineImpl` | `internal/policyengine.RangerPolicyEngine` | Выбор решения и политики, определившей доступ |
| `RangerDefaultPolicyEvaluator` | `internal/policyevaluator.RangerDefaultPolicyEvaluator` | Ресурсы, записи allow/deny, исключения и условия |
| `ServicePolicies` | `internal/snapshot.ServicePolicies` | Чтение полной выгрузки с метаданными, зональными и теговыми политиками |
| `ServiceTags`, `RangerRoles`, `RangerUserStore` | одноимённые типы в `internal/model` | Теги, снимок ролей и атрибуты пользователей и групп |
| `RangerRolesUtil`, `RangerAuthContext` | `internal/model.RoleIndex` | Эффективные роли пользователя с учётом групп, вложенных ролей и группы `public` |
| `RangerValidityScheduleValidator`, `RangerValidityScheduleEvaluator` | `internal/validityschedule` | Проверка календарных правил и применимости политики на момент запроса |
| `RangerAdminRESTClient` | `internal/adminclient.Client` | Условная загрузка политик, ролей, тегов и пользователей по HTTP(S) |
| `RangerTagEnricher`, `RangerTagForEval` | `internal/tagenricher.Enricher`, `internal/model.TagForEval` | Назначения, наследование и сроки применимости тегов ресурса |
| `RangerAuditPolicyEvaluator` | `internal/auditfilter.Filters` | Правила аудита для ресурсного и тегового репозитория |

Последовательность переноса — эталон Java, правила доступа, обогащение контекста, теги и зоны, скрипты, маскирование и фильтры, аудит, загрузка снимков, REST PDP и интеграционные тесты Greenplum. Сравнение с Java ведётся при одинаковых входных данных и настройках.

В `testdata/apache/` хранятся неизменённые наборы из `agents-common/src/test/resources/policyengine/`. Пять запросов проверяют приоритеты, десять — роли, семь — дополнительные наборы ресурсов. Ещё одиннадцать используют иерархию Greenplum `database → schema → table`. Среди них явный запрет на вставку, одинаковые имена таблиц в разных базах, группы, шаблоны, владелец таблицы и обе границы временного разрешения. Сравнение всех 33 решений выполняется до передачи результата в SQL backend. [Исходные тесты Apache Ranger](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/resources/policyengine)

Отдельные JUnit- и Go-тесты используют одни и те же 47 сценариев `validityscheduler/` для проверки валидности, числа ошибок и применимости расписаний. Исходный набор задаёт системный часовой пояс `America/Los_Angeles`. Для воспроизводимой оценки расписания передайте `accessTime` в запросе и задайте тот же системный часовой пояс, что у эталонного Java-процесса.

Ещё 17 запросов Greenplum проверяют конфликт теговой и ресурсной политики, приоритеты, фильтр аудита, изменение назначений и граничные миллисекунды срока действия. Всего компаратор сверяет 50 решений ACCESS. На десяти исходных запросах Apache он также сверяет тип, атрибуты и способ сопоставления каждого найденного тега ещё до оценки политик.

## Границы текущего порта

`policystore.Store.InstallDocuments` публикует согласованные политики, роли и теги одной операцией. Обновлять назначения тегов можно отдельно от политик. Во время обновления читатели продолжают работать с прежней версией. Некорректное обновление возвращает ошибку, прежняя версия остаётся доступной.

`adminclient.Client` читает четыре вида документов. При HTTP 304 клиент возвращает признак `NotModified`: вызывающий код продолжает использовать имеющийся документ. Для аутентификации и TLS можно передать настроенный `http.Client`. Встроенный вход по Kerberos, фоновый периодический опрос и сервер Apache PDP REST относятся к следующим этапам.

Офлайн-команда оценивает ресурсные и теговые политики ACCESS и применяет фильтры аудита из снимка. Для тегов есть отдельная сверка с настоящим `RangerTagEnricher` и Java PDP на одних и тех же входных данных. Зоны безопасности, маски и фильтры строк требуют дальнейшего переноса. Полноценная интеграция в Greenplum 6 потребует проверок SQL через хук, передачи контекста запроса и применения результатов маскирования и фильтрации. Флаг `isAudited` отражает решение о необходимости аудита. Отправка события в систему аудита — отдельный этап.
