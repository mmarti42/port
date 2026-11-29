# Ranger PDP на Go для Greenplum 6

**Навигация** [пользователям — запуск и эксплуатация](docs/users/README.md) · [агентам — исходники и проверки](docs/agents/README.md) · [приёмочный корпус и запуск](docs/acceptance.md) · [результаты проверок](docs/status.md).

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

Порт охватывает загрузку снимков и обработку запросов авторизации для Greenplum. Существующее SQL-расширение формирует запрос и применяет ответ в базе. Для разработки и проверки PDP достаточно снимков, запросов и эталонного Java-движка. [Матрица покрытия Greenplum 6](docs/GREENPLUM-6-COVERAGE.md) · [Реестр исходников Ranger](docs/RANGER-2.9.0-INVENTORY.tsv)

Имена пользователей, групп и ролей сравниваются по исходным единицам UTF-16. Например, одна и та же политика разрешает SELECT пользователю `"n\ud800"` и отклоняет `"n\ufffd"`. В скриптовых условиях Goja воспроизводит чтение глобальных переменных через Ranger JSR-223, включая результат `"string"` у `var x; typeof x`. [Проверить оба решения в Docker](docs/users/policies.md#одиночная-кодовая-единица-в-имени) · [Глобальные переменные и границы сравнения](docs/users/policies.md#глобальные-переменные-скрипта)

## Разработка в Docker

```sh
docker compose run --rm dev
```

Команда запускает тесты команд и библиотек Go PDP из `cmd/` и `internal/`. Каталог проекта монтируется в `/src`, кеши компиляции и модулей находятся в Docker volumes. Для этого прогона достаточно контейнера Go.

Чтобы проверить права Greenplum по сохранённым ответам Ranger, выполните `docker compose run --rm acceptance-rights`. В выводе указаны число запросов и все расхождения для загрузки снимка и восстановления кеша. [Состав набора и критерий сдачи](docs/acceptance.md)

## Проверка запроса Greenplum по локальному снимку

Из корня репозитория эту команду можно выполнить в PowerShell или в shell Linux.

```sh
echo '{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}' | docker compose --profile tools run --rm -T --build check-access -service gpdb_dev -policies /data/testdata/greenplum/greenplum_access.json
```

Для этого запроса результат содержит `isAllowed: true`, `isAudited: true`, `policyId: 101` и `policyVersion: 7`. С `"accessType":"insert"` та же политика возвращает `isAllowed: false`. Образ `check-access` содержит статический Go-бинарник. Решение выдаётся в stdout одним JSON-объектом, ошибка чтения или оценки даёт ненулевой код выхода.

Для своей выгрузки положите файл `ServicePolicies` в каталог проекта и передайте его путь относительно `/data`. Имя в `-service` должно совпадать с `serviceName` в JSON. Флаг `-roles` принимает путь к выгрузке `RangerRoles`. Если при холодном старте Ranger Admin возвращает для ролей HTTP 304, PDP применяет полученные политики с пустым набором членств. Прямое разрешение пользователю продолжает работать. После первой выгрузки ролей HTTP 304 сохраняет уже полученные назначения. [Проверка холодного старта и обновления](internal/refresher/initial_roles_test.go) В примере используется тестовая модель сервиса с тремя уровнями ресурсов.

Если в `ServicePolicies.tagPolicies` заданы политики, полный снимок назначений можно передать через `-tags /data/tags.json`. Для штатного `RangerFileBasedTagRetriever` путь задаёт само определение сервиса. Пустой снимок с именем сервиса означает отсутствие назначений. При последующих обновлениях из Admin HTTP 304 сохраняет установленный снимок. Для проверки срока действия задайте `accessTime` в запросе. В сценариях `EXPIRES_ON` запрет уже действует в момент истечения срока.

Если в определении сервиса указан `RangerAdminTagRetriever` и при холодном старте Admin возвращает HTTP 403 или 500 на запрос тегов, PDP применяет полученные ресурсные политики. До загрузки назначений теговые правила не могут разрешить или запретить доступ по тегу. Ошибка загрузки попадает в журнал, а следующий опрос запрашивает назначения с версии −1. [Загрузка и восстановление тегов](docs/users/operations.md)

Скриптовые условия и подстановки `${{...}}` исполняет goja. Их поведение сверяется с Rhino из Apache Ranger 2.9.0. Политика может создавать объекты, вызывать функции и замыкания, обрабатывать массивы через `map`, `filter` и `reduce`, использовать `Map`, `Set`, регулярные выражения и JSON. Например, условие `var rule = {groups: ['analysts', 'finance']}; rule.groups.some(function(g) { return ctx.isInGroup(g); })` разрешает доступ участнику любой из двух групп. До первой выгрузки ролей `IS_IN_ROLE('fin-admin')` возвращает `false`. При появлении роли следующий запрос проверяет фактическое членство. Последовательные подстановки одного шаблона видят общие локальные переменные и функции. Следующий запрос получает новую среду.

При установке снимка PDP проверяет имена внешних привязок и вызовы `ctx`, включая код внутри функций и условных ветвей. Ссылка на сторонний Java-класс или неизвестный метод `ctx` вызывает ошибку с указанием условия. В условиях политик и шаблонах запросов доступны семь методов Rhino для `Set` (`union`, `intersection`, `difference`, `symmetricDifference`, `isSubsetOf`, `isSupersetOf`, `isDisjointFrom`) и `Map.groupBy`. Например, `Map.groupBy([1,2,3], x => x % 2).get(1)` возвращает `[1,3]`. Для ключей из массива `[1, parseInt('1'), 1]` Rhino создаёт две группы Java. После переноса групп в JS `Map` выражение `Map.groupBy([10,20,30], (_,i) => [1,parseInt('1'),1][i]).get(1)` даёт `[20]`. Go сохраняет также идентичность ранее созданной строки при повторном использовании результата конкатенации. Для числовых ключей учитываются порядок присваиваний, постоянные ветви, проверенные циклы и вложенные функции Rhino. Отдельные вызовы `String.raw` с одинаковым текстом создают разные ключи в `Map` и `Set`. Повторное использование одной переменной находит прежний ключ. Для повторного числового ключа, класс которого установить не удалось, PDP возвращает диагностику. Обращение по вычисляемому имени к другим неперенесённым расширениям, например `Array.prototype.toSource`, также вызывает диагностику. [Общие тесты политик и шаблонов](testdata/greenplum/requestscripts/)

В JavaScript политик Greenplum запрещён встроенный `eval`. Go PDP возвращает `DENY`, причину `JavaScript eval is disabled` и ID применимой политики. [Пример политики и команда проверки](docs/users/policies.md#запрет-javascript-eval)

Условия `RangerScriptConditionEvaluator` читают первый элемент `values`. В Ranger 2.9.0 движок выбирается по типу сервиса, а `evaluatorOptions.engineName` используется для журнала. Для шаблонного условия значение `false` или `no` без учёта регистра инвертирует результат `scriptTemplate`. Если текст шаблона пуст, обычное условие выполняется, а инвертированное возвращает `false`. [Политики и параметры оценщиков](testdata/greenplum/embedded/script_options.json)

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

Для подключения к своему сервису укажите в аргументах контейнера

```sh
-service gpdb_dev -admin-url https://ranger.example.org:6182 \
  -admin-principal gpplugin/db.example.org@EXAMPLE.ORG -admin-keytab /run/keys/plugin.keytab \
  -krb5-config /etc/krb5.conf -admin-ca /run/certs/ranger-ca.pem \
  -refresh 30s -cache /var/lib/pdp/gpdb_dev.json
```

Смонтируйте файлы конфигурации и ключей для чтения, каталог кеша — для записи. Имя сервиса и принципалы в примере заменяются значениями стенда. В стандартной конфигурации PDP запрашивает у Admin политики, роли, назначения тегов и user store. Источники назначений тегов и пользовательских атрибутов определяет конфигурация обработчиков сервиса. HTTP 304 сохраняет локальную версию компонента. Если один ответ не удаётся проверить, активной остаётся предыдущая полная версия. После перезапуска она восстанавливается с диска. Ответ Ranger об удалении сервиса сбрасывает состояние и записывает метку удаления в кеш. Обычный 404 оставляет действующую версию в работе. До первой успешной загрузки или восстановления HTTP API возвращает 503 на запрос решения.

Для проверки на одноразовом MIT KDC выполните `docker compose --profile verification run --rm kerberos-test`. Ключи тестового realm создаются внутри контейнера. Для записи событий аудита в формате JSON Lines сервер принимает `-audit-file /var/log/pdp/events.jsonl` или `-audit-file -` для stdout.

Флаги `-policy-deltas` и `-tag-deltas` включают запрос изменений после первой полной загрузки. PDP применяет их к известной версии и сохраняет полный снимок в кеше. Если изменения требуют повторной синхронизации, PDP запрашивает полную выгрузку. Текущие запросы продолжают использовать последнюю успешно установленную версию.

Параметр `-disable-tag-policy-evaluation` соответствует `ranger.plugin.greenplum.policyengine.option.disable.tagpolicy.evaluation`. При значении `true` полная загрузка или восстановление из кеша пропускает теговые политики и объявленные в теговом сервисе обработчики контекста. Обработчик тегов в определении самого Greenplum продолжает назначать теги ресурсам.

У инкрементального обновления в Ranger 2.9.0 другая семантика. Если при включённом флаге приходит дельта с созданием теговой политики, работающий PDP может начать её применять. После перезапуска с тем же флагом теговая политика снова пропускается. Это проверяется для доступа, маскирования и фильтрации строк. [Сценарии обновления и восстановления](testdata/greenplum/evaluator-state/tag-repository.json)

Флаг `-disable-custom-conditions` соответствует настройке `ranger.plugin.greenplum.policyengine.option.disable.custom.conditions` и по умолчанию выключен. Если его включить, Ranger пропускает штатные и скриптовые условия политик и их отдельных правил при проверке доступа. Это может изменить решение и ID выбранной политики. При запросе разрешений движок продолжает считать условными отдельные правила с исходным непустым списком условий. Поэтому ответ `/permissions` и решение `/authorize` могут различаться у одного пользователя на одном ресурсе. [Проверки конфигурации и дельт на Java и Go](testdata/greenplum/plugin_options/custom_conditions)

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

Строка `alice=approved` в этом файле удовлетворяет условию политики `String(GET_USER_ATTR('clearance')) === 'approved'` для пользователя `alice`. Для пути из Java classpath смонтируйте каталог и передайте `-userstore-resource-dir`. Сервер перечитывает источники при каждом `-refresh`, в том числе при работе с локальным файлом политик. Удаление файла даёт пустой набор атрибутов. При временной ошибке URL сохраняется последний принятый документ этого обработчика, в том числе после восстановления из кеша. Решение по запросу использует уже загруженные данные. [Проверка через HTTP API](internal/refresher/multiusers_test.go) · [Сверка с классами Ranger](oracle/userstore/MultiSourceUserStoreOracle.java)

Если объединённый документ уже готов, передайте `-userstore /data/merged-users.json` для локального запуска либо `-userstore-source-file /data/merged-users.json` для периодической загрузки вместе с политиками из Ranger Admin. При замене такого файла сохраняйте возрастающую версию `userStoreVersion`.

Скрипты могут читать имена пользователей, групп и членства через `ctx.getRequestContextAttribute('USERSTORE')`. Оба CLI принимают `-dedup-strings=true|false`. По умолчанию включена штатная дедупликация Ranger, эквивалентная `ranger.plugin.greenplum.dedup.strings=true`. При `false` имена в JSON сохраняют порядок ключей. В локальном снимке группы одного пользователя сохраняют порядок массива. Ranger Admin и восстановленный кэш используют порядок Java `HashSet`. Это влияет на политики, сравнивающие текст снимка. Для Go-карты, переданной без исходного порядка вставки, порядок имён с одинаковым хешем может отличаться. Дата в строке использует часовой пояс процесса. [Примеры вывода](testdata/greenplum/userstore/display.json) · [Сравнение режимов](testdata/greenplum/userstore/dedup.json)

## Сравнение с Java

```sh
docker compose --profile verification run --rm --build parity
```

Команда собирает Go PDP и эталон Apache Ranger 2.9.0. Оригинальные JUnit-тесты выполняются с библиотеками из официального образа Apache. Дополнительный прогон записывает решения Java на общих входах Apache и Greenplum, включая каждую из 13 стадий теста инкрементального изменения политик. Для скриптовых условий Java использует Rhino, Go — goja. Для запуска достаточно Docker с Compose.

Для каждого запроса сравниваются `isAccessDetermined`, `isAllowed`, `isAudited`, `policyId` и `policyVersion`, включая `null`. При расхождении команда выводит имя сценария, поле и оба значения и завершается с ошибкой. Обмен идёт через JSON внутри одноразового контейнера.

Для некоторых прав результат зависит от истории обращений к данному экземпляру движка. После первой оценки всех записей политики Ranger включает предварительный отбор прав с учётом регистра. Например, при правах сервиса `select` и `insert` и единственной записи политики с правами `select` и `read` последовательность запросов `READ`, `read`, `READ` даёт `ALLOW`, `ALLOW`, `DENY`. Если та же запись охватывает также `insert`, все три запроса разрешены. Go отслеживает первую оценку каждой записи. Для составных запросов с `IGNOREIFNOTDENIEDACCESSTYPES` порядок параллельных проверок в Java также может влиять на результат. Сравнительные сценарии фиксируют порядок запросов на свежем движке. [Публичные запросы](testdata/greenplum/embedded/cases.json) · [Составные права](testdata/greenplum/greenplum_composite.json)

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

Компаратор сверяет 29 ответов ACL, в том числе публичный `/permissions`. Четыре запроса взяты из оригинального набора Apache `tests_resource_permissions.json`. Набор Greenplum дополняет их проверками ролей, `public`, исключений, приоритетов, тегов, зон, подразумеваемых прав, масок и фильтров строк. Для дочерних ресурсов проверяются исключение повторов и выбор ID политики при нескольких разрешённых столбцах. Для `/authorize` и `/authorizeMulti` сравниваются также имена полей JSON, опущенные значения и текст ошибок проверки запроса.

Офлайн-команда принимает `-type access|datamask|rowfilter|acl`. В режиме `acl` достаточно ресурса, а для раскрытия ролей нужны `-roles FILE -disable-role-resolution=false`. Снимок атрибутов можно передать через `-userstore`. Флаги `-use-ranger-groups` и `-use-only-ranger-groups` управляют источником групп пользователя. При неподдерживаемой настройке или выражении установка завершается диагностикой. Покрытие остальных штатных условий, параметров и вариантов запроса отслеживается по матрице Greenplum 6.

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
