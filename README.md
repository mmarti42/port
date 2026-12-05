# Ranger PDP для Greenplum 6

В ветке `feature/greenplum-cpp-engine` находится встраиваемая библиотека C++17 для Greenplum. По готовому снимку она проверяет доступ, выбирает маску столбца или фильтр строк и возвращает ACL ресурса. Эталон в Docker — Apache Ranger 2.9.0. [Запуск и интерфейс C++](cpp/README.md) · [Карта Java ↔ C++ с путями в Go](cpp/CLASS-MAP.md)

В стенде с Ranger Admin фоновый процесс координатора GP6 компилирует политики и публикует их в динамической общей памяти (DSM). Точные имена таблиц он записывает в общий массив по 64 байта на имя. Во время проверки прав SQL-бэкенды читают этот массив прямо из DSM. [Запуск, смена политики и измерения памяти](greenplum/dsm-runtime/README.md)

Если воркеру не удаётся получить, скомпилировать или опубликовать политики, все защищённые проверки возвращают DENY до следующей успешной полной загрузки. Штатный ответ HTTP 304 для действующей версии сохраняет решения по ней. [Обработка ошибок обновления](greenplum/dsm-runtime/README.md#как-открывается-доступ-после-сбоя)

Для загрузки политик из Ranger с Kerberos укажите на координаторе principal воркера и путь к его keytab. Воркер сам получает билет и обновляет его в памяти процесса. [Настройка Kerberos по keytab в GP6](greenplum/dsm-runtime/README.md#kerberos-по-keytab)

Для исследования аварий есть отдельный стенд, где само решение принимает `bgworker` с `BGWORKER_SHMEM_ACCESS`. Он показывает, что происходит с соседними соединениями и открытой транзакцией при исключении C++ или гибели воркера. [Проверка аварий в GP6](greenplum/cpp-runtime/README.md)

[Сборка и проверка C++](cpp/README.md#проверка-в-docker) · [Docker для Go PDP](#развёртывание-в-docker) · [Подключение к Ranger Admin](#обновление-из-ranger-admin) · [Навигация по исходникам Go](#навигация-по-исходникам) · [Тестовые кейсы](#тестовые-кейсы) · [Руководство пользователя](docs/users/README.md) · [Справочник для агентов](docs/agents/README.md) · [Приёмка](docs/acceptance.md) · [Результаты](docs/status.md)

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

Порт охватывает загрузку снимков и обработку запросов авторизации для Greenplum. Существующее SQL-расширение формирует запрос и применяет ответ в базе. Для разработки и проверки PDP достаточно снимков, запросов и эталонного Java-движка. [Матрица покрытия Greenplum 6](docs/GREENPLUM-6-COVERAGE.md) · [Реестр исходников Ranger](docs/RANGER-2.9.0-INVENTORY.tsv)

Для встраивания в **background worker Greenplum 6** есть C-интерфейс к Go PDP. Воркер загружает библиотеку после `fork` и синхронно проверяет права внутри собственного процесса. В комплекте есть стенд GP6 с тестовыми политиками и SQL-запросами, по которым можно проверить разрешение и отказ. [Запуск и подключение к своему bgworker](greenplum/README.md) · [Заголовок C](greenplum/native/gp_pdp_go.h)

Go PDP возвращает `DENY` с причиной `JavaScript execution is disabled`, когда запрос попадает под политику со скриптом. Это действует также для `_expression` со значением `true` и для вычисляемых фрагментов `${{…}}`. [Область запрета и пример запуска](docs/users/policies.md#javascript-в-политиках-greenplum)

## Развёртывание в Docker

Для запуска на Linux нужны Git, работающий Docker Engine и Docker Compose v2. Команда клонирования использует SSH-доступ к GitHub. При первой сборке Docker скачивает образы и зависимости и собирает Go-бинарник. В репозитории есть снимок сервиса `gpdb_dev` и клиент с тестовым запросом. Этот стенд работает автономно от Greenplum и Ranger Admin.

```sh
git clone git@github.com:mmarti42/port.git
cd port
docker compose version
docker compose --profile pdp up --build -d pdp
docker compose --profile pdp exec -T pdp wget -qO- http://127.0.0.1:8080/health/ready
docker compose --profile pdp run --rm pdp-client
```

В ответе `/health/ready` проверьте **оба поля**. `ready: true` означает, что сервер принимает запросы, а `loadedServicesCount: 1` подтверждает, что снимок загружен. Клиент проверяет права `alice` на таблицу `analytics.public.orders` одним вызовом `POST /authz/v1/authorize`. Ожидается HTTP 200 со следующими решениями.

| Поле ответа | Ожидаемое значение |
|---|---|
| `decision` | `DENY` |
| `permissions.select.access.decision` | `ALLOW`, политика 101 версии 7 |
| `permissions.insert.access.decision` | `DENY`, политика 101 версии 7 |

В стандартном [compose.yaml](compose.yaml) каталог `testdata/` смонтирован только для чтения. Адрес `127.0.0.1:8080` доступен внутри контейнера PDP. Сервис `pdp-client` использует его сетевое пространство и передаёт заголовок `X-Remote-User: alice`. Для диагностики и остановки стенда выполните команды ниже.

```sh
docker compose --profile pdp logs --tail=50 pdp
docker compose --profile pdp stop pdp
```

Для **своих политик** можно проверить отдельный запрос на локальной выгрузке или запустить постоянный HTTP-сервис рядом с Greenplum и получать обновления из Ranger Admin. [Проверка собственной выгрузки на Linux](docs/users/operations.md#ручная-проверка-действующих-политик-на-linux) · [Развёртывание с Ranger Admin и Kerberos](#обновление-из-ranger-admin)

## Разработка в Docker

```sh
docker compose run --rm dev
```

Команда запускает тесты команд и библиотек Go PDP из `cmd/` и `internal/`. Каталог проекта монтируется в `/src`, кеши компиляции и модулей находятся в Docker volumes. Для этого прогона достаточно контейнера Go.

## Тестовые кейсы

Начните с `cases[0]` в [object-rights-http/http.json](testdata/greenplum/object-rights-http/http.json). У каждого кейса есть имя, HTTP-путь, вызывающий пользователь (`caller`), тело запроса (`body`) и полный ожидаемый ответ (`expected`). В первом кейсе пользователь `reader` запрашивает `connect` к базе `sample`. Ожидаются HTTP 200, решение `ALLOW`, политика `1000` версии `1003`. [Снимок политик для этого запроса](testdata/greenplum/object-rights-http/policies.json)

В профиле приёмки прав Greenplum `acceptance-rights` **7 636 кейсов**. Один кейс — сочетание запроса и снимка политик. Один и тот же запрос может проверять разные порядки политик.

| Что проверяется | Кейсов |
|---|---:|
| [Права на объекты Greenplum](testdata/greenplum/object-rights-http/README.md) | 180 |
| [Изолированные права](testdata/greenplum/object-rights-http/isolated/) и [производные права](testdata/greenplum/object-rights-http/implied/) | 580 + 40 |
| [Пересечения политик](testdata/greenplum/acceptance-interactions/) | 800 |
| [Приоритеты и исключения](testdata/greenplum/priority-exceptions/) | 544 |
| [Списки ресурсов](testdata/greenplum/resource-sets/) | 2 304 |
| [Пакетные запросы для пар объектов](testdata/greenplum/batch-grants/) и [всех 27 прав](testdata/greenplum/batch-grants/full-width/) | 2 916 + 116 |
| [Перестановки политик доступа, масок и фильтров строк](testdata/greenplum/policy-order/) | 156 |

```sh
docker compose --profile verification run --rm acceptance-rights
```

Команда сверяет все кейсы при установке снимка и повторяет их после восстановления кеша. Итого **15 272 сравнения полных HTTP-ответов**. На каждой фазе 7 583 ответа сверяются с Apache Ranger, ещё 53 — с ожидаемым отказом при запрете JavaScript. [Сценарий запуска](scripts/test-greenplum-rights.sh) · [Критерий приёмки](docs/acceptance.md)

Другие наборы проверяют, в частности, аудит, загрузку снимков, Kerberos и преобразование имён. Go-тесты лежат рядом с кодом в файлах `*_test.go`. Для исходных тестов Apache Ranger 2.9.0 ведётся отдельный реестр из 424 методов с указанием применимости к Greenplum. [Наборы Greenplum](testdata/greenplum/) · [Тестовые данные Apache](testdata/apache/) · [Реестр методов Apache](docs/agents/ranger-tests.json) · [Классификация методов](docs/agents/ranger-tests-review.json)

## Проверка запроса Greenplum по локальному снимку

Из корня репозитория эту команду можно выполнить в PowerShell или в shell Linux.

```sh
echo '{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}' | docker compose --profile tools run --rm -T --build check-access -service gpdb_dev -policies /data/testdata/greenplum/greenplum_access.json
```

Для этого запроса результат содержит `isAllowed: true`, `isAudited: true`, `policyId: 101` и `policyVersion: 7`. С `"accessType":"insert"` та же политика возвращает `isAllowed: false`. Образ `check-access` содержит статический Go-бинарник. Решение выдаётся в stdout одним JSON-объектом, ошибка чтения или оценки даёт ненулевой код выхода.

Для своей выгрузки положите файл `ServicePolicies` в каталог проекта и передайте его путь относительно `/data`. Имя в `-service` должно совпадать с `serviceName` в JSON. Флаг `-roles` принимает путь к выгрузке `RangerRoles`. Если при холодном старте Ranger Admin возвращает для ролей HTTP 304, PDP применяет полученные политики с пустым набором членств. Прямое разрешение пользователю продолжает работать. После первой выгрузки ролей HTTP 304 сохраняет уже полученные назначения. [Проверка холодного старта и обновления](internal/refresher/initial_roles_test.go) В примере используется тестовая модель сервиса с тремя уровнями ресурсов.

Если в `ServicePolicies.tagPolicies` заданы политики, полный снимок назначений можно передать через `-tags /data/tags.json`. Для штатного `RangerFileBasedTagRetriever` путь задаёт само определение сервиса. Пустой снимок с именем сервиса означает отсутствие назначений. При последующих обновлениях из Admin HTTP 304 сохраняет установленный снимок. Для проверки срока действия задайте `accessTime` в запросе. В сценариях `EXPIRES_ON` запрет уже действует в момент истечения срока.

Если в определении сервиса указан `RangerAdminTagRetriever` и при холодном старте Admin возвращает HTTP 403 или 500 на запрос тегов, PDP применяет полученные ресурсные политики. До загрузки назначений теговые правила не могут разрешить или запретить доступ по тегу. Ошибка загрузки попадает в журнал, а следующий опрос запрашивает назначения с версии −1. [Загрузка и восстановление тегов](docs/users/operations.md)

Снимок может содержать одновременно декларативные и скриптовые политики. При отказе из-за JavaScript в ответе указываются ID и версия соответствующей политики. SQL-текст обычной маски или фильтра передаётся расширению Greenplum. Прежние результаты работы Goja и сравнения с Rhino закреплены тегом `js-execution-baseline`. [Срез и известные расхождения](docs/agents/javascript-baseline.md)

## HTTP PDP

| POST | Вход и результат |
|---|---|
| `/authz/v1/authorize` | Пользователь, ресурс, права и контекст. Возвращает решения по каждому праву и запрошенному дочернему ресурсу, применимые маски и фильтры, ID и версии политик. |
| `/authz/v1/authorizeMulti` | Несколько ресурсов одного пользователя. Все проверки используют один снимок. При разных решениях по ресурсам общий результат — `PARTIAL`. |
| `/authz/v1/permissions` | Ресурс и контекст. Возвращает доступы пользователей, групп и ролей из ACL политик. Запрос требует делегирования. |

По умолчанию ACL содержат имена ролей. Флаг `-disable-role-resolution=false` соответствует настройке `ranger.plugin.greenplum.policyengine.option.disable.role.resolution=false` и раскрывает роль в пользователей и группы, включая участников вложенных ролей. Ranger запоминает состав при первом запросе ACL, который затрагивает данную политику. После смены ролей очередная проверка `/authorize` использует актуальное членство, а ранее прочитанная ACL сохраняет прежнее. Дельта пересчитывает ACL затронутых политик при следующем обращении. Полная загрузка сбрасывает все такие результаты.

Для POST задайте `Content-Type: application/json`. Сервер возвращает переданный `X-Request-Id` в заголовке ответа или создаёт UUID. Это позволяет сопоставить запрос и ответ даже при отказе аутентификации. Поле `requestId` в JSON можно задать отдельно для самой проверки доступа.

Описание всех трёх методов в формате WADL доступно по `GET /authz/application.wadl` с теми же учётными данными. Для описания отдельного метода отправьте `OPTIONS` на его адрес с `Accept: application/vnd.sun.wadl+xml`.

Имя сервиса обычно передаётся в `context.serviceName`. Если клиент присылает только `context.serviceType = "greenplum"`, флаг `-default-service-for-type` сопоставляет этот тип со значением `-service`. Это соответствует настройке Java `ranger.authz.servicetype.greenplum.default.service`. Без заданного сопоставления запрос с одним типом получает ошибку Ranger.

Для наблюдения за сервисом доступны `GET /health/live`, `GET /health/ready` и `GET /metrics`. Готовность отражает инициализацию авторизатора и приём запросов. В `loadedServicesCount` видна загрузка снимка Greenplum. Счётчики Prometheus учитывают вызовы методов авторизатора, включая решения `DENY` с HTTP 200, ошибки валидации и отказы в делегировании. Запросы, остановленные фильтром аутентификации или разбором JSON, до этих счётчиков не доходят. [Общие HTTP-сценарии Java и Go](testdata/greenplum/pdp/servlets.json)

По умолчанию сервер принимает `X-Remote-User` от loopback. В развёртывании за аутентифицирующим прокси задайте его сеть через `-trusted-proxy` и настройте прокси на перезапись заголовка. Для входа напрямую по Kerberos передайте `-http-principal HTTP/pdp.example.org@EXAMPLE.ORG -http-keytab /run/keys/pdp.keytab`. Этот режим использует MIT GSSAPI из образа PDP. Флаги `-tls-cert` и `-tls-key` включают HTTPS. Для проверки другого пользователя или задания групп, ролей и атрибутов ресурса выдайте вызывающему пользователю право через `-delegates`. Входящий запрос без аутентификации получает 401, недостаточные права на делегирование дают 403.

Параметр `-default-delegates` соответствует `ranger.pdp.service.*.delegation.users`. Ranger объединяет этих пользователей со списком `-delegates` для конкретного сервиса. Оба параметра принимают имена через запятую.

Для входа с Bearer JWT укажите доверенный ключ через `-jwt-public-key` или адрес набора ключей через `-jwt-jwks`. Флаг `-jwt-audiences` задаёт допустимые аудитории, а `-authn` задаёт порядок методов, например `-authn jwt,kerberos`. Имя пользователя PDP берёт из `sub` подписанного токена.

При прямом входе по Kerberos флаг `-http-name-rules` принимает правила Hadoop `auth_to_local` для подтверждённого GSSAPI имени. Например, `-http-name-rules 'RULE:[2:$1-$2@$0](.*@EXAMPLE[.]ORG)s/@.*$///L DEFAULT'` преобразует `REPORT/DAILY@EXAMPLE.ORG` в `report-daily`. PDP последовательно проверяет правила, подставляет realm в `$0`, компоненты имени в `$1` и `$2` и применяет Java-совместимое регулярное выражение. Параметры `g` и `/L` включают замену всех совпадений и нижний регистр. При значении `DEFAULT` локальный realm берётся из системной конфигурации Kerberos. Если ни одно правило не подошло, получилась пустая строка или в результате остался символ `/` либо `@`, Ranger возвращает первый компонент исходного принципала. Ошибка синтаксиса правила обнаруживается при запуске. При операции регулярного выражения, для которой Go не может воспроизвести поведение Java во время запроса, PDP возвращает HTTP 401.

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

Для постоянного запуска на Linux рядом с Greenplum создайте в корне клона файл `compose.site.yaml`. Пример публикует HTTPS на порту 8443 только для клиентов на этой машине. PDP скачивает политики из Ranger Admin по Kerberos и сохраняет принятый снимок в Docker volume. Замените `gpdb_dev` точным именем сервиса в Ranger, адреса и принципалы — значениями своего контура.

```yaml
services:
  pdp:
    restart: unless-stopped
    ports:
      - "127.0.0.1:8443:8443"
    volumes:
      - /etc/krb5.conf:/etc/krb5.conf:ro
      - /etc/ranger-pdp:/run/ranger-pdp:ro
      - pdp-cache:/var/lib/pdp
    command: >-
      -service gpdb_dev -listen 0.0.0.0:8443
      -tls-cert /run/ranger-pdp/pdp.crt -tls-key /run/ranger-pdp/pdp.key
      -http-principal HTTP/pdp.example.org@EXAMPLE.ORG -http-keytab /run/ranger-pdp/pdp.keytab
      -admin-url https://ranger.example.org:6182
      -admin-principal gpplugin/db.example.org@EXAMPLE.ORG -admin-keytab /run/ranger-pdp/plugin.keytab
      -admin-ca /run/ranger-pdp/ranger-ca.pem
      -refresh 30s -cache /var/lib/pdp/gpdb_dev.json
volumes:
  pdp-cache:
```

Подготовьте на хосте `/etc/krb5.conf` и файлы в `/etc/ranger-pdp`. Для входящих запросов нужны TLS-сертификат на имя PDP, его закрытый ключ и keytab принципала `HTTP/pdp.example.org`. Для исходящих запросов положите в `ranger-ca.pem` сертификат УЦ, которому доверяете для Ranger Admin, а в `plugin.keytab` — ключ принципала с правом загрузки политик сервиса. Контейнеру требуется сетевой доступ к Ranger Admin и KDC. Команда `curl` ниже использует `pdp-ca.pem` — сертификат УЦ, которому клиент доверяет для PDP.

```sh
docker compose -p gp6-authz -f compose.yaml -f compose.site.yaml --profile pdp up --build -d pdp
curl --fail --cacert /etc/ranger-pdp/pdp-ca.pem \
  --resolve pdp.example.org:8443:127.0.0.1 https://pdp.example.org:8443/health/ready
docker compose -p gp6-authz -f compose.yaml -f compose.site.yaml logs --tail=50 pdp
```

После появления `loadedServicesCount: 1` клиент Greenplum может вызывать `https://pdp.example.org:8443/authz/v1/authorize` с SPNEGO. В этом примере клиент работает на том же хосте и обращается к PDP по имени сертификата через loopback. Если bgworker проверяет права от имени других SQL-пользователей, добавьте его аутентифицированное имя в `-delegates`. [Формат запроса и правила делегирования](docs/users/http.md)

В стандартной конфигурации PDP запрашивает у Admin политики, роли, назначения тегов и user store. Источники назначений тегов и пользовательских атрибутов определяет конфигурация обработчиков сервиса. HTTP 304 сохраняет локальную версию компонента. Если один ответ не удаётся проверить, активной остаётся предыдущая полная версия. После перезапуска она восстанавливается с диска. Ответ Ranger об удалении сервиса сбрасывает состояние и записывает метку удаления в кеш. Обычный 404 оставляет действующую версию в работе. До первой успешной загрузки или восстановления HTTP API возвращает 503 на запрос решения.

Для проверки на одноразовом MIT KDC выполните `docker compose --profile verification run --rm kerberos-test`. Ключи тестового realm создаются внутри контейнера. Для записи событий аудита в формате JSON Lines сервер принимает `-audit-file /var/log/pdp/events.jsonl` или `-audit-file -` для stdout.

Флаги `-policy-deltas` и `-tag-deltas` включают запрос изменений после первой полной загрузки. PDP применяет их к известной версии и сохраняет полный снимок в кеше. Если изменения требуют повторной синхронизации, PDP запрашивает полную выгрузку. Текущие запросы продолжают использовать последнюю успешно установленную версию.

Параметр `-disable-tag-policy-evaluation` соответствует `ranger.plugin.greenplum.policyengine.option.disable.tagpolicy.evaluation`. При значении `true` полная загрузка или восстановление из кеша пропускает теговые политики и объявленные в теговом сервисе обработчики контекста. Обработчик тегов в определении самого Greenplum продолжает назначать теги ресурсам.

У инкрементального обновления в Ranger 2.9.0 другая семантика. Если при включённом флаге приходит дельта с созданием теговой политики, работающий PDP может начать её применять. После перезапуска с тем же флагом теговая политика снова пропускается. Это проверяется для доступа, маскирования и фильтрации строк. [Сценарии обновления и восстановления](testdata/greenplum/evaluator-state/tag-repository.json)

Флаг `-disable-custom-conditions` соответствует `ranger.plugin.greenplum.policyengine.option.disable.custom.conditions` и по умолчанию выключен. При `true` PDP пропускает обычные условия, а для скриптовой политики сохраняет мотивированный `DENY`. Настройки запуска для включения JavaScript нет. [Политики и результат](docs/users/policies.md#javascript-в-политиках-greenplum)

Флаг `-disable-context-enrichers` соответствует свойству `ranger.plugin.greenplum.policyengine.option.disable.context.enrichers`. Значение `true` отключает объявленные в ресурсном и теговом сервисах обработчики контекста. Для одного обработчика можно задать `"IsEnabled": "false"` в его `enricherOptions`. Ranger сравнивает значение без учёта регистра и сохраняет пробелы, поэтому `"FaLsE"` отключает обработчик, а `" false "` оставляет его включённым. Настройка применяется к назначениям тегов, атрибутам пользователей и геолокации.

Флаги `-disable-tag-retriever` и `-disable-userstore-retriever` соответствуют свойствам Ranger `ranger.plugin.greenplum.policyengine.option.disable.tag.retriever` и `ranger.plugin.greenplum.policyengine.option.disable.userstore.retriever`. Оба по умолчанию выключены. При включении соответствующий обработчик остаётся активным и принимает явный снимок через `-tags` или `-userstore`. Автоматическое чтение его источника прекращается. Это позволяет проверять политику на фиксированном наборе тегов или атрибутов пользователя. [Проверка тегов](internal/policystore/tag_retriever_switch_test.go) · [Проверка пользовательских атрибутов](internal/refresher/user_retriever_switch_test.go)

### Пользовательские атрибуты из нескольких источников

Для `RangerMultiSourceUserStoreRetriever` Go PDP сам собирает атрибуты по записям `retriever…` из `enricherOptions`. Штатный `GetFromDataFile` читает Java Properties, `GetFromURL` запрашивает токен и получает JSON по HTTP(S), а источник `role` извлекает атрибуты из имён ролей с учётом вложенного членства. Каждый обработчик публикует собственный `RangerUserStore`. Если у сервиса только такие обработчики, PDP обращается к ним за атрибутами и пропускает маршрут user store в Ranger Admin.

Например, следующее объявление в `serviceDef.contextEnrichers` привязывает атрибут `clearance` к файлу внутри контейнера.

```json
{
  "name": "UserAttributes",
  "enricher": "org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher",
  "enricherOptions": {
    "userStoreRetrieverClassName": "org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever",
    "retriever_1_api": "attrName=clearance,dataFile=/data/clearance.properties"
  }
}
```

Строка `alice=approved` задаёт атрибут `clearance` пользователя `alice`. Для пути из Java classpath смонтируйте каталог и передайте `-userstore-resource-dir`. Сервер перечитывает источники при каждом `-refresh`, в том числе при работе с локальным файлом политик. Удаление файла даёт пустой набор атрибутов. При временной ошибке URL сохраняется последний принятый документ этого обработчика, в том числе после восстановления из кеша. Решение по запросу использует уже загруженные данные. [Проверка через HTTP API](internal/refresher/multiusers_test.go) · [Сверка с классами Ranger](oracle/userstore/MultiSourceUserStoreOracle.java)

Если объединённый документ уже готов, передайте `-userstore /data/merged-users.json` для локального запуска либо `-userstore-source-file /data/merged-users.json` для периодической загрузки вместе с политиками из Ranger Admin. При замене такого файла сохраняйте возрастающую версию `userStoreVersion`.

Оба CLI принимают `-dedup-strings=true|false`. По умолчанию включена штатная дедупликация Ranger, эквивалентная `ranger.plugin.greenplum.dedup.strings=true`. [Параметры запуска](docs/users/operations.md#важные-локальные-параметры)

## Сравнение с Java

```sh
docker compose --profile verification run --rm --build parity
```

Команда собирает Go PDP и эталон Apache Ranger 2.9.0. Оригинальные JUnit-тесты используют библиотеки из официального образа Apache. Входы без скриптов сравниваются с результатом Ranger, а для применимой политики с JavaScript ожидаемый ответ Go — мотивированный `DENY`. [Профили проверок](docs/acceptance.md)

Для каждого запроса сравниваются `isAccessDetermined`, `isAllowed`, `isAudited`, `policyId` и `policyVersion`, включая `null`. При расхождении команда выводит имя сценария, поле и оба значения и завершается с ошибкой. Обмен идёт через JSON внутри одноразового контейнера.

Для некоторых прав результат зависит от истории обращений к данному экземпляру движка. После первой оценки всех записей политики Ranger включает предварительный отбор прав с учётом регистра. Например, при правах сервиса `select` и `insert` и единственной записи политики с правами `select` и `read` последовательность запросов `READ`, `read`, `READ` даёт `ALLOW`, `ALLOW`, `DENY`. Если та же запись охватывает также `insert`, все три запроса разрешены. Go отслеживает первую оценку каждой записи. Для составных запросов с `IGNOREIFNOTDENIEDACCESSTYPES` порядок параллельных проверок в Java также может влиять на результат. Сравнительные сценарии фиксируют порядок запросов на свежем движке. [Публичные запросы](testdata/greenplum/embedded/cases.json) · [Составные права](testdata/greenplum/greenplum_composite.json)

## Навигация по исходникам

Для разбора одного `POST /authz/v1/authorize` начните с `Handler.authorize`. Он проверяет вызывающего пользователя и передаёт текущий снимок в `authz.Authorize`. Дальше `View.PrepareAccess` готовит запрос, а `PreparedAccess.Evaluate` запускает оценку доступа. Так можно проследить, откуда в HTTP-ответе появились решение, ID и версия политики. [HTTP-обработчик](internal/pdprest/handler.go) → [контракт авторизации](internal/authz/api.go) → [подготовка запроса](internal/policystore/prepared_access.go) → [оценка по снимку](internal/policystore/store.go) → [движок](internal/policyengine/engine.go) → [оценщик отдельной политики](internal/policyevaluator/evaluator.go)

| Что нужно найти | Где смотреть |
|---|---|
| Как вызвать Go PDP из bgworker GP6 | [C ABI](greenplum/native/gp_pdp_go.h), [регистрация воркера и SQL hooks](greenplum/native/gp_pdp.c), [оценка запроса](greenplum/pdp/server.go) и [сквозная SQL-проверка](greenplum/scripts/smoke.py). |
| Параметры сервера, источники политик, аутентификация | [Точка входа ranger-pdp](cmd/ranger-pdp/main.go). Для одного запроса к файлам используйте [точку входа check-access](cmd/check-access/main.go). |
| Где скачиваются и обновляются снимки | [Клиент Ranger Admin](internal/adminclient/client.go), [цикл Refresher.Refresh](internal/refresher/refresher.go), [источник именованных файлов](internal/refresher/named_files.go), [восстановление из кеша](internal/policystore/cache.go). |
| Почему вернулись маска, фильтр строк, ACL или отказ из-за JavaScript | [Маски и фильтры](internal/transformpolicy/engine.go), [права на ресурс](internal/authz/permissions.go), [распознавание скриптовой политики](internal/policyevaluator/eval_gate.go) и [применение запрета](internal/policystore/eval_gate.go). |
| Как решение попадает в аудит | [Формирование события из результата](internal/policystore/audit.go) и [группировка и запись JSONL](internal/audit/handler.go). |
| С чем сравнивать Go при расхождении | Исходники Apache [RangerPdpREST](oracle/pdp/src/RangerPdpREST.java), [RangerEmbeddedAuthorizer](oracle/embedded/RangerEmbeddedAuthorizer.java) и [RangerAuthzPlugin](oracle/embedded/RangerAuthzPlugin.java). Пути к остальным исходникам релиза и их SHA-256 собраны в [реестре](docs/RANGER-2.9.0-INVENTORY.tsv). |
| Где взять политику, запрос и ожидаемый ответ | [Наборы Apache](testdata/apache/), [сценарии Greenplum](testdata/greenplum/), [HTTP-тест прав на объекты](internal/pdprest/object_rights_http_test.go) и [сравнение результатов Java и Go](cmd/parity/main.go). |

## Навигация по исходным классам

| Java в Apache Ranger | Go в этом репозитории | Назначение |
|---|---|---|
| `RangerPolicy` и вложенные модели | [internal/model.Policy](internal/model/model.go) | Политики и записи доступа |
| `RangerServiceDef` | [internal/model.ServiceDef](internal/model/model.go) | Иерархии ресурсов и виды доступа |
| `RangerAccessRequestImpl`, `RangerAccessResult` | [internal/model.AccessRequest](internal/model/model.go), [internal/model.AccessResult](internal/model/model.go) | Вход и выход движка |
| `RangerPolicyEngineImpl` | [internal/policyengine.RangerPolicyEngine](internal/policyengine/engine.go) | Выбор решения и политики, определившей доступ |
| `RangerDefaultPolicyEvaluator` | [internal/policyevaluator.RangerDefaultPolicyEvaluator](internal/policyevaluator/evaluator.go) | Ресурсы, записи allow/deny, исключения и условия |
| `ServicePolicies` | [internal/snapshot.ServicePolicies](internal/snapshot/snapshot.go) | Чтение полной выгрузки с метаданными, зональными и теговыми политиками |
| `ServiceTags`, `RangerRoles`, `RangerUserStore` | одноимённые типы в [internal/model](internal/model/documents.go) | Теги, снимок ролей и атрибуты пользователей и групп |
| `RangerRolesUtil`, `RangerAuthContext` | [internal/model.RoleIndex](internal/model/documents.go) | Эффективные роли пользователя с учётом групп, вложенных ролей и группы `public` |
| `RangerDefaultRequestProcessor`, `RegEx` | [internal/requestprocessor](internal/requestprocessor/processor.go) | Нормализация имён, email, групп, IP и полей кластера перед обогащением |
| `RangerFileBasedGeolocationProvider`, `GeolocationFileStore` | [internal/geolocation](internal/geolocation/geolocation.go) | Локальные диапазоны IP и атрибуты `LOCATION_*` в контексте |
| `RangerValidityScheduleValidator`, `RangerValidityScheduleEvaluator` | [internal/validityschedule](internal/validityschedule/) | Проверка календарных правил и применимости политики на момент запроса |
| `RangerAdminRESTClient` | [internal/adminclient.Client](internal/adminclient/client.go) | Условная загрузка политик, ролей, тегов и пользователей по HTTP(S) |
| `RangerPolicyDeltaUtil`, `RangerServiceTagsDeltaUtil` | [internal/snapshot.ApplyPolicyDelta](internal/snapshot/delta.go), [internal/snapshot.ApplyTagDelta](internal/snapshot/tagdelta.go) | Установка обновлений и восстановление полного снимка |
| `RangerTagEnricher`, `RangerTagForEval` | [internal/tagenricher.Enricher](internal/tagenricher/enricher.go), [internal/model.TagForEval](internal/model/model.go) | Назначения, наследование и сроки применимости тегов ресурса |
| `RangerAuditPolicyEvaluator` | [internal/auditfilter.Filters](internal/auditfilter/filters.go) | Правила аудита для ресурсного и тегового репозитория |
| `RangerZoneResourceMatcher`, `RangerPolicyRepository` | [internal/securityzone](internal/securityzone/matcher.go), [internal/policystore](internal/policystore/zones.go) | Выбор зоны и её ресурсных и теговых политик |
| `RangerDataMaskPolicyItem`, `RangerRowFilterPolicyItem` | [internal/transformpolicy](internal/transformpolicy/engine.go), [internal/policyevaluator](internal/policyevaluator/transform.go) | Выбор SQL-маски и фильтра строк, отказ при вычисляемой JavaScript-подстановке |
| `RangerAuthzPlugin`, `RangerEmbeddedAuthorizer`, `RangerPdpREST` | [internal/authz](internal/authz/), [internal/pdprest](internal/pdprest/handler.go) | Преобразование имени ресурса и пакетных запросов, результат PDP и HTTP-интерфейс |
| `RangerResourceACLs`, `RangerResourcePermissions` | [internal/resourceacl](internal/resourceacl/), [internal/authz](internal/authz/) | ACL ресурса и представление прав в API |

Сравнение охватывает правила доступа, обогащение контекста, теги и зоны, маскирование, фильтрацию, аудит и публичные ответы PDP. Исходные скриптовые сценарии Ranger сохранены в историческом корпусе. [Срез JavaScript](docs/agents/javascript-baseline.md)

В `testdata/apache/` хранятся исходные наборы Apache. Дополнительные сценарии Greenplum проверяют приоритеты и конфликты, одинаковые имена объектов в разных базах, группы, шаблоны, владельцев и границы срока действия. [Исходные тесты Apache Ranger](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/resources/policyengine)

Отдельные JUnit- и Go-тесты используют одни и те же 47 сценариев `validityscheduler/` для проверки валидности, числа ошибок и применимости расписаний. Исходный набор задаёт системный часовой пояс `America/Los_Angeles`. Для воспроизводимой оценки расписания передайте `accessTime` в запросе и задайте тот же системный часовой пояс, что у эталонного Java-процесса.

Компаратор отдельно сверяет тип, атрибуты и способ сопоставления назначенных тегов. В набор также входят конфликты теговой и ресурсной политики, зональные сценарии, фильтры аудита, маски и выражения в ресурсах и результатах.

## Границы текущего порта

Для интеграции с существующим расширением границей проекта служит запрос и ответ PDP. Расширение собирает контекст и применяет решение внутри Greenplum. Стенд показывает этот путь от SQL-проверки на координаторе через фоновый процесс до Go-движка и обратно. [Интерфейс и ограничения SQL-адаптера](greenplum/README.md)

Компаратор сверяет 29 ответов ACL, в том числе публичный `/permissions`. Четыре запроса взяты из оригинального набора Apache `tests_resource_permissions.json`. Набор Greenplum дополняет их проверками ролей, `public`, исключений, приоритетов, тегов, зон, подразумеваемых прав, масок и фильтров строк. Для дочерних ресурсов проверяются исключение повторов и выбор ID политики при нескольких разрешённых столбцах. Для `/authorize` и `/authorizeMulti` сравниваются также имена полей JSON, опущенные значения и текст ошибок проверки запроса.

Офлайн-команда принимает `-type access|datamask|rowfilter|acl`. В режиме `acl` достаточно ресурса, а для раскрытия ролей нужны `-roles FILE -disable-role-resolution=false`. Снимок атрибутов можно передать через `-userstore`. Флаги `-use-ranger-groups` и `-use-only-ranger-groups` управляют источником групп пользователя. При неподдерживаемой настройке установка завершается диагностикой. Скрипт в политике обрабатывается при проверке запроса по [контракту JavaScript](docs/users/policies.md#javascript-в-политиках-greenplum). Покрытие остальных штатных условий, параметров и вариантов запроса отслеживается по матрице Greenplum 6.

Для преобразования имён корпус Ranger RegEx содержит 315 056 случаев. Во всех 315 056 случаях совпали точные единицы UTF-16, включая 25 имён с непарными суррогатами. При разборе JSON имён пользователей, групп и ролей Go сохраняет такие имена отдельно от U+FFFD. Поддержаны Java-флаги `i/m/s/d/u/U/x`, вложенные классы и их пересечения, притяжательные квантификаторы, нумерованные и именованные группы и обратные ссылки, свойства Unicode и синтаксис замены Java. Для `\N{…}` используются имена символов из Temurin 17.0.21+9, включая имена внутри диапазонов. Для встроенного флага `(?c)` классы символов учитывают канонически эквивалентные написания по JDK 17. Например, `[é]` принимает как `é`, так и `e` с комбинируемым акцентом. Проверено 170 177 полных совпадений и 4 872 поисковых случая. Для 41 канонического шаблона проверено ещё 15 580 сочетаний с непарными единицами UTF-16 и 31 контрольный Unicode-вход. Для ретроспективных проверок отдельно сопоставлены 24 624 наблюдения JDK и 15 запросов Greenplum. Проверяются выбор ближайшего начала, содержимое групп при возврате к другой альтернативе и результат при ошибочном шаблоне. Все 24 624 наблюдения совпали с Java. Для переполнения границ дополнительно проверены 13 832 наблюдения, 249 контрольных входов и 60 полных HTTP-ответов при установке и после восстановления кеша. При загрузке правил Go диагностирует более сложные переполнения длины ретроспективной проверки и `\b{g}` в составе другого выражения. В цепочке правил имён Go сохраняет промежуточные единицы UTF-16 для поддерживаемых следующих правил. Для суррогатных шаблонов и таких цепочек отдельно сопоставлены 8 320 поисков, 3 120 преобразований и 12 решений Greenplum. Для регистронезависимых обратных ссылок проверены ещё 20 516 примеров, включая смещения UTF-16, именованные группы и исключения JDK. В девяти запросах Greenplum совпали преобразованное имя и решение по политике. Для самостоятельных `\b`, `\B`, якорей и простых проверок вперёд сопоставлены 7 714 наборов смещений UTF-16 и результатов замены. Go сохраняет обе единицы UTF-16, если подстановка разделяет суррогатную пару. После пустого совпадения внутри составного выражения поиск может продолжаться с младшей единицы UTF-16. Для выражений, где требуется неподдержанная операция с границами слов или графем на этой позиции, сохраняется диагностика. Поиск с `\X` учитывает возможный старт внутри суррогатной пары. На 10 580 входах с непарными единицами UTF-16 совпали смещения, группы захвата и замены. Отдельные `\X` и `\b{g}` обрабатывают составные символы, флаги и emoji с ZWJ. Для графем проверены 8 749 дополнительных случаев, включая смещения совпадений в UTF-16. Ещё 18 060 наблюдений проверяют `\X` в ретроспективном условии, в том числе захват предшествующей группы. Для преобразования регистра используется Unicode root locale. Неизвестный класс преобразования, неоднозначный email и преобразование регистра групп без group mapper возвращают диагностику. Время выполнения регулярного выражения ограничено. [Корпус и команды проверки](testdata/apache/requestprocessor/README.md) · [Преобразование запроса в Apache](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/service/RangerDefaultRequestProcessor.java) · [Реализация Ranger RegEx](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/ugsync-util/src/main/java/org/apache/ranger/ugsyncutil/transform/RegEx.java)

## Геолокация из локального файла

В `serviceDef.contextEnrichers` можно объявить штатный provider:

```json
{"name":"FileBasedLocation","enricher":"org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider","enricherOptions":{"FilePath":"/etc/ranger/geo/geo.txt","ForceRead":"false","IPInDotFormat":"true","geolocation.meta.prefix":"GP_"}}
```

`FileBasedLocation` здесь — произвольное имя определения. Для точечного и числового форматов применяется один Java-класс. Пути `/etc/ranger/geo/geo.txt` и `/etc/ranger/geo/geo_long.txt` содержат встроенные неизменённые примеры Apache 2.9.0; существующий читаемый файл по указанному пути имеет приоритет. Для числового файла задайте `IPInDotFormat: "false"`. Для своих данных смонтируйте файл в контейнер и укажите его `FilePath`. Без явного пути Ranger использует `/etc/ranger/data/geo.txt`; этот путь нужно обеспечить файлом.

Первая строка без комментария — имена полей: `FROM_IP,TO_IP,COUNTRY_CODE,COUNTRY_NAME,...`. Остальные строки содержат включительные границы диапазона и значения. Парсер повторяет `StringUtils.split` upstream: пропускает пустые поля, сохраняет пробелы внутри полей и не обрабатывает CSV-кавычки. Атрибуты из совпавшей строки попадают в контекст как `LOCATION_GP_COUNTRY_CODE`, `LOCATION_GP_COUNTRY_NAME` и далее. Скриптовое условие читает их через `ctx.getRequestContextAttribute('LOCATION_GP_COUNTRY_CODE')`. При отсутствии совпадения provider сохраняет уже существующий контекст, как Java; приложение определяет доверие к присланным атрибутам.

По умолчанию `ForceRead` и `IPInDotFormat` включены. `ForceRead: "false"` повторно использует загруженную БД для того же пути в рамках Store. При включённом `ForceRead` новая установка снимка перечитывает файл; ошибка повторной загрузки сохраняет последнюю успешную БД. Если начального файла или корректных метаданных нет, Go PDP отклоняет установку с диагностикой. Оценка запроса не выполняет файловых или сетевых операций. Lookup принимает IP-литералы, включая числовые короткие формы IPv4; DNS-имена не разрешаются. Диапазоны, signed-overflow и преобразование IPv6 следуют фактическому коду Ranger 2.9, а не общей GeoIP-библиотеке.

Проверены все 16 запросов исходного `test_policyengine_geo.json` и 35 общих наблюдений Java/Go: атрибуты обоих форматов, границы, перекрытия, пустые CSV-поля, signed-overflow и повторное чтение файла. [Исходник provider](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/contextenricher/RangerAbstractGeolocationProvider.java) · [Исходник file store](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/store/file/GeolocationFileStore.java)

## Назначения тегов из файла

Когда в `RangerTagEnricher.enricherOptions` задан `tagRetrieverClassName` со значением `org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever`, Go PDP читает JSON `ServiceTags` по пути `serviceTagsFileName` внутри контейнера. Для имён из Java classpath укажите каталог смонтированных ресурсов через `-tag-resource-dir`. Например, `serviceTagsFileName=/policyengine/tags.json` и `-tag-resource-dir /resources` дают резервный путь `/resources/policyengine/tags.json`. Если у сервиса только файловые источники тегов, при обновлении из Admin запрашиваются политики, роли и пользователи. При одновременной настройке файлового и серверного источников каждый обработчик использует свой документ в порядке, заданном в определении сервиса.

В Ranger 2.9.0 файловый retriever возвращает снимок один раз за инициализацию, в том числе при положительном `tagFileCount`. Перезапуск или новая полная загрузка политик перечитывают файл. Запрос, обычный опрос и обновление членства используют принятые назначения. Когда файл временно недоступен, сохранённые в кеше назначения можно восстановить. [Реализация Apache Ranger](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/plugin/contextenricher/RangerFileBasedTagRetriever.java)
