# Ranger PDP на Go для Greenplum 6

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

Порт охватывает загрузку снимков и обработку запросов авторизации для Greenplum. Существующее SQL-расширение формирует запрос и применяет ответ в базе. Для разработки и проверки PDP достаточно снимков, запросов и эталонного Java-движка. [Матрица покрытия Greenplum 6](docs/GREENPLUM-6-COVERAGE.md) · [Реестр исходников Ranger](docs/RANGER-2.9.0-INVENTORY.tsv)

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

## HTTP PDP

Из каталога проекта выполните

```sh
docker compose --profile pdp up --build -d pdp
docker compose --profile pdp run --rm pdp-client
```

Клиент отправляет `POST /authz/v1/authorize` для `alice` с правами `select` и `insert` на `table:analytics/public/orders`. Ожидаются `select → ALLOW`, `insert → DENY` и общий `DENY`. Обе записи указывают политику 101 версии 7. Для этого примера клиент использует loopback контейнера PDP. Порт на хост публиковать не требуется.

| POST | Вход и результат |
|---|---|
| `/authz/v1/authorize` | Пользователь, ресурс, права и контекст. Возвращает решения по каждому праву и запрошенному дочернему ресурсу, применимые маски и фильтры, ID и версии политик. |
| `/authz/v1/authorizeMulti` | Несколько ресурсов одного пользователя. Все проверки используют один снимок. При разных решениях по ресурсам общий результат — `PARTIAL`. |
| `/authz/v1/permissions` | Ресурс и контекст. Возвращает доступы пользователей, групп и ролей из ACL политик. Запрос требует делегирования. |

По умолчанию сервер принимает `X-Remote-User` от loopback. В развёртывании за аутентифицирующим прокси задайте его сеть через `-trusted-proxy` и настройте прокси на перезапись заголовка. Для входа напрямую по Kerberos передайте `-http-principal HTTP/pdp.example.org@EXAMPLE.ORG -http-keytab /run/keys/pdp.keytab`. Этот режим использует MIT GSSAPI из образа PDP. Флаги `-tls-cert` и `-tls-key` включают HTTPS. Для проверки другого пользователя или задания групп, ролей и атрибутов ресурса выдайте вызывающему пользователю право через `-delegates`. Входящий запрос без аутентификации получает 401, недостаточные права на делегирование дают 403.

Для входа с Bearer JWT укажите доверенный ключ через `-jwt-public-key` или адрес набора ключей через `-jwt-jwks`. Флаг `-jwt-audiences` задаёт допустимые аудитории, а `-authn` задаёт порядок методов, например `-authn jwt,kerberos`. Имя пользователя PDP берёт из `sub` подписанного токена.

## Обновление из Ranger Admin

Для подключения к своему сервису укажите в аргументах контейнера

```sh
-service gpdb_dev -admin-url https://ranger.example.org:6182 \
  -admin-principal gpplugin/db.example.org@EXAMPLE.ORG -admin-keytab /run/keys/plugin.keytab \
  -krb5-config /etc/krb5.conf -admin-ca /run/certs/ranger-ca.pem \
  -refresh 30s -cache /var/lib/pdp/gpdb_dev.json
```

Смонтируйте файлы конфигурации и ключей для чтения, каталог кеша — для записи. Имя сервиса и принципалы в примере заменяются значениями стенда. PDP обращается к четырём маршрутам Admin для политик, ролей, назначений тегов и user store. HTTP 304 сохраняет локальную версию компонента. Если один ответ не удаётся проверить, активной остаётся предыдущая полная версия. После перезапуска она восстанавливается с диска. Ответ Ranger об удалении сервиса сбрасывает состояние и записывает метку удаления в кеш. Обычный 404 оставляет действующую версию в работе. До первой успешной загрузки или восстановления HTTP API возвращает 503 на запрос решения.

Для проверки на одноразовом MIT KDC выполните `docker compose --profile verification run --rm kerberos-test`. Ключи тестового realm создаются внутри контейнера. Для записи событий аудита в формате JSON Lines сервер принимает `-audit-file /var/log/pdp/events.jsonl` или `-audit-file -` для stdout.

Флаги `-policy-deltas` и `-tag-deltas` включают запрос изменений после первой полной загрузки. PDP применяет их к известной версии и сохраняет полный снимок в кеше. Если изменения требуют повторной синхронизации, PDP запрашивает полную выгрузку. Текущие запросы продолжают использовать последнюю успешно установленную версию.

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
| `RangerZoneResourceMatcher`, `RangerPolicyRepository` | `internal/securityzone`, `internal/policystore` | Выбор зоны и её ресурсных и теговых политик |
| `RangerDataMaskPolicyItem`, `RangerRowFilterPolicyItem` | `internal/transformpolicy`, `internal/policyevaluator` | Выбор маски и фильтра строк, подстановка выражений из контекста запроса |
| `RangerAuthzPlugin`, `RangerEmbeddedAuthorizer`, `RangerPdpREST` | `internal/authz`, `internal/pdprest` | Преобразование имени ресурса и пакетных запросов, результат PDP и HTTP-интерфейс |
| `RangerResourceACLs`, `RangerResourcePermissions` | `internal/resourceacl`, `internal/authz` | ACL ресурса и представление прав в API |

Сравнение охватывает правила доступа, обогащение контекста, теги и зоны, скрипты, маскирование, фильтрацию, аудит и публичные ответы PDP. Java и Go получают одинаковые политики, снимки и запросы.

В `testdata/apache/` хранятся исходные наборы Apache. Дополнительные сценарии Greenplum проверяют приоритеты и конфликты, одинаковые имена объектов в разных базах, группы, шаблоны, владельцев и границы срока действия. [Исходные тесты Apache Ranger](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/resources/policyengine)

Отдельные JUnit- и Go-тесты используют одни и те же 47 сценариев `validityscheduler/` для проверки валидности, числа ошибок и применимости расписаний. Исходный набор задаёт системный часовой пояс `America/Los_Angeles`. Для воспроизводимой оценки расписания передайте `accessTime` в запросе и задайте тот же системный часовой пояс, что у эталонного Java-процесса.

Компаратор отдельно сверяет тип, атрибуты и способ сопоставления назначенных тегов. В набор также входят конфликты теговой и ресурсной политики, зональные сценарии, фильтры аудита, маски и выражения в ресурсах и результатах.

## Границы текущего порта

Для интеграции с существующим расширением границей проекта служит запрос и ответ PDP. Как расширение собирает контекст и применяет решение внутри Greenplum, определяется его реализацией. Ранее созданный [стенд с экспериментальным адаптером](greenplum/README.md) хранится отдельно.

Для 26 запросов к ACL компаратор сверяет как внутренний `RangerResourceACLs`, так и публичный ответ `/permissions`. Четыре запроса взяты из оригинального набора Apache `tests_resource_permissions.json`. Набор Greenplum дополняет их проверками ролей, `public`, исключений, приоритетов, тегов, зон и политик маскирования и фильтрации.

Офлайн-команда принимает `-type access|datamask|rowfilter`. Снимок атрибутов можно передать через `-userstore`. Флаги `-use-ranger-groups` и `-use-only-ranger-groups` управляют источником групп пользователя. При неподдерживаемой настройке или выражении установка завершается диагностикой. Покрытие остальных штатных условий, параметров и вариантов запроса отслеживается по матрице Greenplum 6.
