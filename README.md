# Ranger PDP на Go для Greenplum 6

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

Порт охватывает загрузку снимков и обработку запросов авторизации для Greenplum. Существующее SQL-расширение формирует запрос и применяет ответ в базе. Для разработки и проверки PDP достаточно снимков, запросов и эталонного Java-движка. [Матрица покрытия Greenplum 6](docs/GREENPLUM-6-COVERAGE.md) · [Реестр исходников Ranger](docs/RANGER-2.9.0-INVENTORY.tsv)

## Разработка в Docker

```sh
docker compose run --rm dev
```

Команда запускает тесты команд и библиотек Go PDP из `cmd/` и `internal/`. Каталог проекта монтируется в `/src`, кеши компиляции и модулей находятся в Docker volumes. Для этого прогона достаточно контейнера Go.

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

При прямом входе по Kerberos Go PDP использует первую часть принципала. Например, `alice/host@EXAMPLE.ORG` даёт пользователя `alice`. У Java PDP отдельно настраиваются правила Hadoop `auth_to_local`; пользовательские правила этого преобразования пока остаются за границей реализации Go.

Флаг `-convert-email-to-user` включает обработку имени из email: сначала точный поиск `_emailAddress` в Ranger user store, затем, если соответствия нет, часть перед первым `@`. Например, этот запуск сопоставляет `alice@example.org` с `alice` из тестового снимка и заполняет поля кластера:

```sh
docker compose --profile pdp run --rm pdp -service gpdb_dev \
  -policies /data/greenplum/greenplum_access.json \
  -userstore /data/apache/requestprocessor/userstore.json \
  -convert-email-to-user -cluster-name dev -cluster-type on-prem
```

Запрос с `user.name: "alice@example.org"`, заголовком `X-Remote-User: alice@example.org` и правом `select` на `table:analytics/public/orders` получает `ALLOW`. Флаги `-use-ranger-groups` и `-use-only-ranger-groups` соответственно дополняют или заменяют входные группы после преобразования имени.

Для контекста с forwarded IP второй пример включает штатное правило Ranger — первый адрес из массива при отсутствии `clientIpAddress`:

```sh
docker compose --profile pdp run --rm pdp -service gpdb_dev \
  -policies /data/greenplum/greenplum_access.json -use-forwarded-ip
```

```json
{"user":{"name":"alice"},"access":{"resource":{"name":"table:analytics/public/orders"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev","forwardedIpAddresses":["203.0.113.7","192.0.2.10"]}}
```

Здесь IP запроса для условий и аудита — `203.0.113.7`. Приложение, отправляющее JSON, формирует цепочку адресов. Явно заданный `clientIpAddress`, включая пустую строку, сохраняется. `-forwarded-trusted-proxies` принимает точные строки IP, без CIDR, и сравнивает их с `AccessRequest.remoteIPAddress`; штатный embedded HTTP-контракт Ranger не передаёт это поле, поэтому непустой список в таком запросе отключает выбор forwarded IP. Независимый флаг `-trusted-proxy` управляет доверием к заголовку аутентификации HTTP и принимает CIDR.

Флаг `-name-transformation` отдельно включает регистр и стандартный `RegEx` из `ServicePolicies.serviceConfig`. Поддерживаются ключи `ranger.plugins.conf.ldap.username.caseconversion` / `groupname.caseconversion` (`lower`, `upper`), `ranger.plugins.conf.mapping.username.handler` / `groupname.handler` со значением `org.apache.ranger.ugsyncutil.transform.RegEx`, `username.regex` / `groupname.regex` под тем же префиксом `ranger.plugins.conf.mapping` и `regex.separator`. Дополнительные правила имеют суффиксы `.1`, `.2` до первого пропуска. Задавайте separator явно, например `/` для `s/@EXAMPLE\\.ORG$//`: upstream не подставляет `/` при отсутствующем ключе. Порядок обработки: регистр → RegEx → email → Ranger groups → роли, зоны и теги. Пользовательская JSON-отметка `ISREQUESTPREPROCESSED` не пропускает этот этап.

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

Для установки с `RangerMultiSourceUserStoreRetriever` на входе нужен объединённый документ `RangerUserStore`, содержащий группы и атрибуты из используемых источников. В офлайн-режиме передайте его через `-userstore /data/merged-users.json`. При работе с Ranger Admin используйте `-admin-url … -userstore-source-file /data/merged-users.json`. В этом режиме PDP перечитывает файл при каждом обновлении и получает остальные три компонента из Admin. Обновлённый файл заменяйте атомарно, сохраняя возрастающую версию `userStoreVersion`. Ошибка чтения или разбора при обновлении оставляет в работе последнее принятое поколение.

## Сравнение с Java

```sh
docker compose --profile verification run --rm --build parity
```

Команда собирает Go PDP и эталон Apache Ranger 2.9.0. Оригинальные JUnit-тесты выполняются с библиотеками из официального образа Apache. Дополнительный прогон записывает решения Java на общих входах Apache и Greenplum, включая каждую из 13 стадий теста инкрементального изменения политик. Для скриптовых условий Java использует Rhino, Go — goja. Для запуска достаточно Docker с Compose.

Для каждого запроса сравниваются `isAccessDetermined`, `isAllowed`, `isAudited`, `policyId` и `policyVersion`, включая `null`. При расхождении команда выводит имя сценария, поле и оба значения и завершается с ошибкой. Обмен идёт через JSON внутри одноразового контейнера.

Для составных прав важен момент инициализации политики. В повторных запусках теста с `IGNOREIFNOTDENIEDACCESSTYPES` параллельный обход запросов через Java `parallelStream()` давал и `ALLOW`, и `DENY` на одном снимке для одного пользователя. В Go элементы политики компилируются при установке снимка. Для воспроизводимого сравнения собственная серия `greenplum_composite.json` задаёт порядок запросов. Отдельный JUnit-тест на свежем Java-движке сначала проверяет назначенное право, затем дважды проверяет составной запрос другого пользователя. Оба раза ожидается `DENY`. Исходные наборы Apache по-прежнему исполняются параллельно.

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
| `RangerDefaultRequestProcessor`, `RegEx` | `internal/requestprocessor` | Нормализация имён, email, групп, IP и полей кластера перед обогащением |
| `RangerFileBasedGeolocationProvider`, `GeolocationFileStore` | `internal/geolocation` | Локальные диапазоны IP и атрибуты `LOCATION_*` в контексте |
| `RangerValidityScheduleValidator`, `RangerValidityScheduleEvaluator` | `internal/validityschedule` | Проверка календарных правил и применимости политики на момент запроса |
| `RangerAdminRESTClient` | `internal/adminclient.Client` | Условная загрузка политик, ролей, тегов и пользователей по HTTP(S) |
| `RangerPolicyDeltaUtil`, `RangerServiceTagsDeltaUtil` | `internal/snapshot.ApplyPolicyDelta`, `internal/snapshot.ApplyTagDelta` | Установка обновлений и восстановление полного снимка |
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

Компаратор сверяет 27 ответов ACL, в том числе публичный `/permissions`. Четыре запроса взяты из оригинального набора Apache `tests_resource_permissions.json`. Набор Greenplum дополняет их проверками ролей, `public`, исключений, приоритетов, тегов, зон, подразумеваемых прав, масок и фильтров строк. Для `/authorize` и `/authorizeMulti` сравниваются также имена полей JSON, опущенные значения и текст ошибок проверки запроса.

Офлайн-команда принимает `-type access|datamask|rowfilter`. Снимок атрибутов можно передать через `-userstore`. Флаги `-use-ranger-groups` и `-use-only-ranger-groups` управляют источником групп пользователя. При неподдерживаемой настройке или выражении установка завершается диагностикой. Покрытие остальных штатных условий, параметров и вариантов запроса отслеживается по матрице Greenplum 6.

Для преобразования имён общий набор Java/Go проверяет группы, порядок правил, captures, концевые якоря и proxy IP. Преобразование регистра использует Unicode root locale. Произвольные Java-классы mapper не загружаются. Regex поддерживает подстановки, обычные/named captures, lookaround и dotall; флаги `d/i/m/u/U/x`, Unicode word boundaries, possessive quantifiers, вложенные классы и их пересечения, свойства вне Unicode general categories, многозначные backreferences в search pattern, code-point и surrogate escapes отклоняются. Это явная граница совместимости с Java Pattern. Regex имеет ограничение времени выполнения; неоднозначный email в user store отклоняется при включённом преобразовании. Ошибка группы при case conversion без group mapper воспроизводится как диагностическая ошибка (в Ranger 2.9 это null-mapper exception). [Исходник preprocessing](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/service/RangerDefaultRequestProcessor.java) · [Исходник RegEx](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/ugsync-util/src/main/java/org/apache/ranger/ugsyncutil/transform/RegEx.java)

## Геолокация из локального файла

В `serviceDef.contextEnrichers` можно объявить штатный provider:

```json
{"name":"FileBasedLocation","enricher":"org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider","enricherOptions":{"FilePath":"/etc/ranger/geo/geo.txt","ForceRead":"false","IPInDotFormat":"true","geolocation.meta.prefix":"GP_"}}
```

`FileBasedLocation` здесь — произвольное имя определения. Для точечного и числового форматов применяется один Java-класс. Пути `/etc/ranger/geo/geo.txt` и `/etc/ranger/geo/geo_long.txt` содержат встроенные неизменённые примеры Apache 2.9.0; существующий читаемый файл по указанному пути имеет приоритет. Для числового файла задайте `IPInDotFormat: "false"`. Для своих данных смонтируйте файл в контейнер и укажите его `FilePath`. Без явного пути Ranger использует `/etc/ranger/data/geo.txt`; этот путь нужно обеспечить файлом.

Первая строка без комментария — имена полей: `FROM_IP,TO_IP,COUNTRY_CODE,COUNTRY_NAME,...`. Остальные строки содержат включительные границы диапазона и значения. Парсер повторяет `StringUtils.split` upstream: пропускает пустые поля, сохраняет пробелы внутри полей и не обрабатывает CSV-кавычки. Атрибуты из совпавшей строки попадают в контекст как `LOCATION_GP_COUNTRY_CODE`, `LOCATION_GP_COUNTRY_NAME` и далее. Скриптовое условие читает их через `ctx.getRequestContextAttribute('LOCATION_GP_COUNTRY_CODE')`. При отсутствии совпадения provider сохраняет уже существующий контекст, как Java; приложение определяет доверие к присланным атрибутам.

По умолчанию `ForceRead` и `IPInDotFormat` включены. `ForceRead: "false"` повторно использует загруженную БД для того же пути в рамках Store. При включённом `ForceRead` новая установка снимка перечитывает файл; ошибка повторной загрузки сохраняет последнюю успешную БД. Если начального файла или корректных метаданных нет, Go PDP отклоняет установку с диагностикой. Оценка запроса не выполняет файловых или сетевых операций. Lookup принимает IP-литералы, включая числовые короткие формы IPv4; DNS-имена не разрешаются. Диапазоны, signed-overflow и преобразование IPv6 следуют фактическому коду Ranger 2.9, а не общей GeoIP-библиотеке.

Проверены все 16 запросов исходного `test_policyengine_geo.json` и 35 общих наблюдений Java/Go: атрибуты обоих форматов, границы, перекрытия, пустые CSV-поля, signed-overflow и повторное чтение файла. [Исходник provider](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/contextenricher/RangerAbstractGeolocationProvider.java) · [Исходник file store](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/store/file/GeolocationFileStore.java)

Классы tag/user-store retriever в определении проверяются, но не исполняются: снимки приходят через `-tags` / `-userstore` либо клиент Ranger Admin. Неизвестный класс выдаёт диагностику. Для `RangerMultiSourceUserStoreRetriever` нужен уже объединённый `RangerUserStore`; URL и role-retrievers из Java-options самостоятельно не запускаются. Офлайн передайте `-policies policies.json -userstore merged.json`. При обновлении политик из Admin используйте авторитетный локальный файл через `-userstore-source-file merged.json`; обычный Admin user store не заменяет объединённый документ.
