# Эксплуатация PDP

## Где выполняются команды

Compose запускается из каталога проекта. `dev` монтирует его в `/src`, статический `check-access` — в `/data`. Сервер `pdp` по умолчанию монтирует только `testdata/` в `/data`. Собственные файлы, каталог кеша и конфигурацию аутентификации нужно смонтировать явно.

Полный актуальный набор параметров.

```sh
docker compose --profile tools run --rm check-access -h
docker compose --profile pdp run --rm pdp -h
```

`-h` выводит справку. Параметры определены в [check-access](../../cmd/check-access/main.go) и [ranger-pdp](../../cmd/ranger-pdp/main.go).

## Локальный вызов embedded authorize

`ranger-pdp` и `check-access` принимают `-rhino-locale` для совместимости с существующими командами запуска. Значение параметра не влияет на отказ по политике с JavaScript. [Текущий контракт](policies.md#javascript-в-политиках-greenplum)

`check-access -type authorize` принимает один JSON-документ в формате типизированного `RangerAuthzRequest`. Поля `user.name` и `access.action` содержат строки. Команда возвращает полный результат embedded API, включая решения по разрешениям и идентификаторы политик.

```sh
docker compose run --rm -T dev go run ./cmd/check-access -service gpdb_dev \
  -type authorize -policies testdata/greenplum/requestscripts/string-identities/policies.json <<'JSON'
{"user":{"name":"alice"},"access":{"action":"alice","resource":{"name":"database:identity_2"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
JSON
```

Для этого запроса Go возвращает `DENY`, причину `JavaScript execution is disabled` и политику `61002/1`. Формат низкоуровневого запроса с `resource.elements` выбирается через `-type access`. [Контракт и пример политики](policies.md#javascript-в-политиках-greenplum)

## Источники снимков

### Именованные файлы Ranger

У `check-access` доступны те же `-local-policy-dir`, `-embedded-policy-dir` и `-app-type`. Standalone-команда загружает документы один раз на запрос. При ошибке чтения обязательного снимка она возвращает ненулевой код.

Параметр `ranger-pdp -local-policy-dir /snapshots` включает чтение каталога при старте и через каждый интервал `-refresh`. Параметр `-embedded-policy-dir /snapshots` использует тот же порядок поиска и хранит каждый успешно прочитанный документ до перезапуска. В контейнер каталог передаётся как обычный том.

```sh
docker compose --profile pdp run --rm -p 8080:8080 \
  -v "$PWD/snapshots:/snapshots:ro" pdp \
  -listen 0.0.0.0:8080 -service gpdb_dev -app-type worker \
  -local-policy-dir /snapshots -refresh 30s
```

| Документ | Первое имя | Второе имя для `-app-type worker` |
|---|---|---|
| Политики | `gpdb_dev.json` | `worker_gpdb_dev.json` |
| Роли | `gpdb_dev_roles.json` | `worker_gpdb_dev_roles.json` |
| Теги | `gpdb_dev_tag.json` | `worker_gpdb_dev_tag.json` |
| Пользователи | `gpdb_dev_userstore.json` | `worker_gpdb_dev_userstore.json` |

PDP выбирает имя отдельно для каждого документа. При пустом `-app-type` запасной префикс равен `greenplum_`. Явный путь в `-policies`, `-roles`, `-tags` или `-userstore` имеет приоритет для соответствующего документа. PDP обращается к именованным назначениям тегов и базе пользователей по конфигурации обогатителей политики. Явный `-userstore` задаёт готовую объединённую базу пользователей.

Для обновления полного документа в режиме `-local-policy-dir` измените его версию и время модификации файла. Точность сравнения времени составляет одну миллисекунду. При равной версии и изменившемся времени PDP продолжает применять прежнее решение. Допускается возврат к предыдущей версии полного снимка. Если файл временно недоступен, PDP продолжает обслуживать запросы с уже загруженными данными. Для подключения непосредственно к Ranger Admin используется отдельный режим `-admin-url`.

### Ручная проверка действующих политик на Linux

Выполните из корня репозитория. В локальном каталоге `$INPUT` должны лежать полный скачанный `policies.json` и два файла запросов в формате `-type access`. Выберите один доступ, который должен разрешать ваш Ranger, и один, который он должен запрещать. Укажите точное имя сервиса из снимка. [Пример тела запроса](../examples/access-select.json)

```sh
INPUT="$PWD/out/operator-input"
SERVICE=gpdb_dev
docker compose --profile tools build check-access
check_request() {
  docker compose --profile tools run --rm -T -v "$INPUT:/input:ro" check-access \
    -service "$SERVICE" -type access -policies /input/policies.json \
    < "$INPUT/$1.json"
}
check_request allow && check_request deny
```

Для проверок, зависящих от ролей, назначений тегов или UserStore, добавьте к вызову соответствующие `-roles /input/roles.json`, `-tags /input/tags.json`, `-userstore /input/userstore.json` и параметры вашего плагина. В запросе укажите группы и контекст, которые передаёт ваше приложение. Команда возвращает JSON для каждого решения. Сверьте `isAllowed`, `isAccessDetermined`, `policyId`, `policyVersion` и при наличии `reason` с ожидаемым результатом. Штатный отказ по политике тоже завершает CLI с кодом 0. Для отдельного сравнения схемы ресурсов и прав с Java используйте [проверку собственного определения](service-definition.md#локальный-скачанный-файл).

### Содержимое снимков

| Документ | Локальный параметр | Что задаёт |
|---|---|---|
| `ServicePolicies` | `-policies FILE` | Определение сервиса, политики, зоны и теговый репозиторий |
| `RangerRoles` | `-roles FILE` | Членство пользователей/групп и вложенные роли |
| `ServiceTags` | `-tags FILE` | Физические назначения тегов ресурсам |
| `RangerUserStore` | `-userstore FILE` | Пользователи, группы, атрибуты и членство для bootstrap/offline |
| Материализованный user store в online-режиме | `-userstore-source-file FILE` | Авторитетный объединённый документ, перечитываемый с обновлениями Admin |
| Принятые документы всех источников | `-cache FILE` | Восстановление последнего поколения после перезапуска |

Для полной выгрузки нужен документ с `serviceDef`. Версии берутся из содержимого документов. После установки версии последующие документы компонента должны сохранять корректную последовательность версий.

`-userstore-source-file` требует `-admin-url` и несовместим с bootstrap `-userstore`. При замене материализованного файла повышайте `userStoreVersion`. Обычный Admin user store и синтетические версии внешних источников учитываются отдельно.

### Отсутствующий UserStore и пустой JSON

Сведения о группах, пользователях и их атрибутах загружает `RangerUserStoreEnricher`. Один из источников данных — `-userstore FILE`. Если служба не объявила обработчик в `serviceDef.contextEnrichers`, флаг `-enable-implicit-userstore-enricher` разрешает добавить его при обнаружении ссылки на атрибуты. По умолчанию флаг выключен. Параметры `-use-ranger-groups` и `-convert-email-to-user` могут включить обработчик и без такой ссылки.

В примере `reader` запрашивает SELECT на базе `attr`. Политика `58001/1` содержит скрипт, поэтому PDP вернёт `DENY` с причиной `JavaScript execution is disabled` при обоих значениях `-enable-implicit-userstore-enricher`. [Снимки и параметры](../../testdata/greenplum/plugin_options/implicit_users/README.md)

```sh
docker compose run --rm dev sh -ec 'd=testdata/greenplum/plugin_options/implicit_users; go run ./cmd/check-access -service gpdb_dev -policies "$d/referenced.json" -userstore "$d/users.json" -enable-implicit-userstore-enricher < "$d/request.json"'
```

Версия UserStore влияет на выбор документа при восстановлении. Явно переданный на старте файл с версией −1 используется во время работы. После перезапуска PDP может использовать ранее сохранённый документ с версией 7. [Входы и проверяемые переходы](../../testdata/greenplum/userstore/dedup.json)

Первая команда возвращает мотивированный `DENY` по скриптовой политике `853/2`. Вторая запускает проверку перезапуска.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/userstore/dedup-policies.json -userstore docs/users/examples/userstore-assigned.json < docs/users/examples/userstore-attribute.json'
docker compose run --rm dev go test ./internal/refresher -run 'TestPublicUserStoreDedup/bootstrap' -count=1
```

## Обновления из Ranger Admin

Сервер принимает `-admin-url` и имя сервиса. Пример набора аргументов для своего окружения.

```text
-service gpdb_dev -admin-url https://ranger.example.org:6182
-admin-principal gpplugin/db.example.org@EXAMPLE.ORG
-admin-keytab /run/keys/plugin.keytab -krb5-config /etc/krb5.conf
-admin-ca /run/certs/ranger-ca.pem -refresh 30s -cache /var/lib/pdp/gpdb_dev.json
```

Домены и принципалы здесь служат заполнителями. Ключи/CA монтируются для чтения, каталог кеша — для записи. Для Basic-аутентификации используются `-admin-user` и переменная окружения `RANGER_ADMIN_PASSWORD`. Пароль задаётся в окружении процесса.

Штатные secure-маршруты клиента.

| Компонент | Путь, к которому добавляется имя сервиса |
|---|---|
| Политики | `/service/plugins/secure/policies/download/` |
| Роли | `/service/roles/secure/download/` |
| Теги | `/service/tags/secure/download/` |
| Пользователи | `/service/xusers/secure/download/` |

Параметр `-admin-legacy-endpoints` выбирает старые пути. Слово secure в маршруте само по себе не включает TLS. HTTPS задаёт схема URL. [Клиент и параметры запросов](../../internal/adminclient/client.go)

При HTTPS имя хоста в `-admin-url` сверяется с SAN сертификата. Например, `*.example.test` подходит для `foo.example.test`. Сертификат с таким SAN для `a.b.example.test` отклоняется до отправки запроса политик. Для внутреннего удостоверяющего центра укажите PEM-файл через `-admin-ca`. [Проверка транспорта Go](../../internal/adminclient/transport_test.go) · [Тест Apache](../../oracle/admin-tls/TestRangerDefaultHostnameVerifier.java)

Для реплик одного Ranger Admin задайте `-admin-url 'https://admin-a.example.org:6182,https://admin-b.example.org:6182'`. При старте клиент выбирает адрес случайно. После сетевой ошибки при установке запроса или HTTP 5xx он пробует следующую реплику по кругу. Полученный 304, 401 или 403 завершает текущий обход. Следующая загрузка начинается с последнего ответившего адреса. При сбое всех реплик `-admin-max-retry-attempts` задаёт число дополнительных обходов (по умолчанию 3), `-admin-retry-interval` задаёт интервал (по умолчанию 1 с). Ноль повторов оставляет один обход всех адресов. У каждого настроенного адреса собственный транспорт, проверка имени TLS и по умолчанию свой SPN `HTTP/hostname`. [Проверка переключения и остановки](../../internal/adminclient/failover_test.go) · [Запуск PDP с двумя Admin](../../cmd/ranger-pdp/admin_cluster_test.go)

`-admin-connect-timeout` ограничивает установление TCP-соединения, включая разрешение имени (по умолчанию 120 с). `-admin-read-timeout` ограничивает ожидание данных (по умолчанию 30 с). Например, снимок может передаваться несколько минут, если данные поступают каждые 5 с. Если уже начатый ответ 200 обрывается, кандидат отбрасывается и PDP продолжает обслуживать запросы с предыдущим снимком. Для ограничения всей попытки скачивания задайте, например, `-admin-request-timeout 5m`. По умолчанию общий лимит отключён. Ноль отключает соответствующий тайм-аут. [Проверки тайм-аутов и непрерывной передачи](../../internal/adminclient/read_timeout_test.go)

Остановка PDP отменяет HTTP-запрос и ожидание следующей попытки. Если Kerberos-библиотека уже получает сервисный билет у KDC, этот синхронный этап завершается по правилам Kerberos-библиотеки. Параметры тайм-аутов Ranger Admin управляют HTTP-обменом.

- HTTP 304 сохраняет ранее принятый компонент. Для политик и ролей также учтён штатный 204.
- Пока скачивается следующий набор, запросы используют последнее опубликованное поколение.
- Снимок с JavaScript в селекторе зоны, фильтра аудита или назначения тега принимается при обновлении. Запрос в его области получает `DENY` с причиной `JavaScript execution is disabled`. Для отказа по самому селектору ID равен −1. [Пример селектора](policies.md#выражения-в-служебных-селекторах)
- Кандидат с ошибкой проверки не заменяет рабочее состояние. У отдельных внешних user-store источников могут сохраняться последние принятые документы согласно retriever-семантике.
- `-policy-deltas` и `-tag-deltas` включают инкрементальные запросы после полного bootstrap. При необходимости повторной синхронизации выполняется полная загрузка.
- Сообщение Ranger об удалении сервиса снимает состояние и оставляет в кеше метку удаления. Обычный HTTP 404 не равен этому сообщению.
- До первой успешной установки или восстановления запрос решения получает 503.

Подробный порядок публикации находится в [refresher](../../internal/refresher/refresher.go), проверки отказов и обновлений — в [тестах](../../internal/refresher/refresher_test.go).

До первой выгрузки ролей HTTP 304 оставляет пустое членство. После принятого `RangerRoles` ответ 304 сохраняет его. Начальный `lastKnownRoleVersion` равен −1 и меняется на версию принятого документа. Прямые политики пользователей работают до появления ролей. [Пример](policies.md#запуск-без-документа-ролей)

На локальном стенде первый запрос с `lastKnownRoleVersion=-1` вернул HTTP 200, `roleVersion: 1` и `rangerRoles: []`. Повторный запрос с `lastKnownRoleVersion=1` вернул HTTP 304 и ноль байт тела. Пустой список виден в первом ответе. По второму ответу нельзя узнать число ролей. [Протокол стенда](../verification-8959ba2.json)

На Linux с действующим Kerberos-билетом задайте `RANGER_URL` до контекстного пути Ranger Admin и `SERVICE` равным имени сервиса в веб-панели. Команда покажет HTTP-статус, заголовки и полученное тело. При первом 304 без кеша повторите опрос с версией −1. Поле `roleVersion` относится только к ролям.

```bash
curl -sS -i --negotiate -u : -G \
  "$RANGER_URL/service/roles/secure/download/$SERVICE" \
  --data-urlencode 'lastKnownRoleVersion=-1' \
  --data-urlencode 'lastActivationTime=0' \
  -H 'Accept: application/json'
```

Политики можно принять до первой выгрузки назначений тегов. Пустое хранилище не даёт совпадений тегов. Ресурсные правила продолжают действовать, включая свои маски и фильтры. [Пример загрузки](policies.md#политики-до-первой-выгрузки-тегов) отделяет отсутствие назначений от наличия `tagPolicies` в политическом снимке.

Для явно объявленного Admin-поставщика тегов действует следующий порядок.

| Событие | Наблюдаемое поведение Go PDP |
|---|---|
| Политика загружена впервые, теги вернули 304 | Политика активна без назначений, версия тегов −1 |
| Политика загружена впервые, теги вернули 403 или 500 | Политика активна без назначений, версия тегов −1. Опрос возвращает ошибку Admin. Следующий запрос тегов отправляет `lastKnownVersion=-1` |
| Политики в кеше нет, Admin вернул 304 на запрос политик и 403 или 500 на запрос тегов | Хранилище остаётся неготовым. Попытка оценки возвращает `ErrNotReady` |
| Приняты теги v7, затем 304 | Назначения v7 сохраняются |
| Приняты теги v7, затем tag 403/404/500/204 | Назначения сохраняются, опрос возвращает диагностическую ошибку. Ready остаётся true |
| Полная политика v12 и tag 500 при кеше v7 | Публикуется 12/7 с диагностикой загрузки тегов |
| Новая полная политика и оборванный ответ с тегами при кеше v7 | Публикуется новая политика с прежними назначениями v7. Ошибка чтения или синтаксиса JSON попадает в диагностику |
| Полный пустой документ тегов v8 | Назначения v7 заменяются пустым набором |

В проверке с пустым кешем Admin отдаёт ресурсную политику v11 и ошибку 403 или 500 при загрузке тегов. Правило 101 разрешает SELECT на `plain` и `held`. На `unconfigured` и `published` PDP возвращает DENY с ID −1. После успешной загрузки назначений v7 тот же SELECT на `held` запрещает теговая политика 203, а на `published` разрешает политика 202. После восстановления кеша первый запрос тегов использует версию −1. Удаление сервиса на стороне источника политик снимает активную политику. Ошибка 404 при запросе одних тегов сохраняет ранее принятые назначения. [Проверка переходов](../../internal/refresher/tag_admin_test.go)

В проверке обновления политика v13 отзывает прямой SELECT на таблицу `plain`. Admin возвращает HTTP 200 для тегов с незавершённым JSON. Запрос к `plain` сразу получает DENY. Назначения v7 продолжают запрещать SELECT на `held` по политике 203 и разрешать его на `published` по политике 202. Политика v14 применяется так же, когда соединение обрывается раньше указанного в HTTP количества байт. Эти результаты сохраняются после перезапуска с кешем. [Java-эталон](../../oracle/deltas/TagAdminRefreshOracle.java)

При загрузке ролей ответы 401/403, иной HTTP-сбой, ошибка JSON и ошибка чтения явно указанного `-roles FILE` остаются ошибками загрузки. Они не превращаются в пустой документ. При сбое обновления сохраняется последнее успешно опубликованное поколение. Причину нужно искать в диагностике клиента и цикла refresh.

## Файловые и внешние обработчики

`RangerFileBasedTagRetriever` читает `serviceTagsFileName` внутри контейнера. Для Java classpath-пути `-tag-resource-dir /resources` задаёт резервный корень. Путь `/policyengine/tags.json` ищется также как `/resources/policyengine/tags.json`. В Ranger 2.9.0 retriever возвращает первый файл один раз за инициализацию. Полная загрузка пересоздаёт его. Обычное обновление членства не перечитывает назначения.

`RangerMultiSourceUserStoreRetriever` собирает документы по объявлениям `retriever…` в `enricherOptions`. Поддержаны Java Properties, HTTP(S) JSON/OAuth и атрибуты из имён ролей. `-userstore-resource-dir` задаёт корень classpath-ресурсов. Источники перечитываются в цикле refresh, включая режим с локальными политиками. Отсутствующий файл даёт пустые атрибуты. При временном отказе URL сохраняются последние принятые данные этого источника. Для готового объединённого документа используйте параметры из таблицы выше. [Описание и примеры источников](../../README.md#пользовательские-атрибуты-из-нескольких-источников)

Геолокация использует локальный `RangerFileBasedGeolocationProvider` с параметрами `FilePath`, `IPInDotFormat`, `ForceRead`, `geolocation.meta.prefix`. Встроены закреплённые примеры `/etc/ranger/geo/geo.txt` и `geo_long.txt`. Существующий файл имеет приоритет. По умолчанию путь другой — `/etc/ranger/data/geo.txt`, его нужно предоставить. При совпадении контекст получает `LOCATION_<prefix><field>`. Поиск выполняется по локальному файлу. [Формат и границы](../../README.md#геолокация-из-локального-файла)

## Важные локальные параметры

| Параметр | Значение и область действия |
|---|---|
| `-service` | Имя единственного обслуживаемого Greenplum-сервиса |
| `-listen` | По умолчанию `127.0.0.1:8080` внутри контейнера |
| `-tls-cert`, `-tls-key` | Включают HTTPS вместе |
| `-refresh` | Интервал обновления, по умолчанию 30 секунд |
| `-use-ranger-groups`, `-use-only-ranger-groups` | Дополнить или заменить группы после преобразования имени |
| `-dedup-strings` | Настройка Ranger для строк UserStore и тегов. По умолчанию `true`. В аудите влияет на порядок ключей внутри строки тега. [Примеры двух режимов](../../testdata/greenplum/audit/README.md) |
| `-name-transformation` | Регистр/RegEx из `ServicePolicies.serviceConfig` |
| `-convert-email-to-user` | Поиск `_emailAddress` в user store, иначе часть перед первым `@` |
| `-use-forwarded-ip` | Выбрать forwarded IP при отсутствии `clientIpAddress` |
| `-forwarded-trusted-proxies` | Точные строки remote IP для выбора forwarded IP. Не CIDR |
| `-cluster-name`, `-cluster-type` | Значения кластера по умолчанию. В `cluster_name` события аудита попадает имя из `context.additionalInfo.clusterName`, в том числе пустая строка. При отсутствии имени или при `null` используется `-cluster-name`, по умолчанию `""`. [Настройка в Ranger Embedded](../../testdata/greenplum/audit/README.md#имя-кластера) |
| `-super-users`, `-super-groups` | Штатные суперсубъекты плагина |
| `-fallback-supported` | Вернуть NOT_DETERMINED там, где включён штатный fallback |
| `-disable-custom-conditions` | По умолчанию `false`. При `true` пропускает обычные условия. Запрет JavaScript действует при любом значении |
| `-disable-context-enrichers` | С `3df4178`. По умолчанию `false`. `true` отключает объявленные обработчики контекста |
| `-disable-tag-retriever` | По умолчанию `false`. Остановить автоматическое получение назначений тегов |
| `-disable-userstore-retriever` | По умолчанию `false`. Остановить автоматическое получение пользовательских атрибутов |
| `-disable-role-resolution` | По умолчанию `true`. `false` раскрывает роли в ACL |
| `-disable-tag-policy-evaluation` | По умолчанию `false`. Влияет на построение тегового репозитория |
| `-audit-file` | JSON Lines аудит. `-` означает stdout |
| `-audit-exclude-users/groups/roles` | Исключения аудита, списки через запятую |

Некоторые параметры preprocessing доступны только серверу. Справка обоих CLI является точным перечнем. Тип проверки CLI выбирает `-type access|datamask|rowfilter|acl`.

`-name-transformation` доступен обоим CLI и по умолчанию равен `false`. Он включает встроенные правила имени из `serviceConfig`, в том числе цепочки RegEx. [Пример с восстановлением корректного имени](policies.md#цепочка-правил-с-промежуточным-utf-16)

Для `-use-forwarded-ip` явно пустой `clientIpAddress` сохраняется. Непустой список `-forwarded-trusted-proxies` сравнивается с нативным `remoteIPAddress`. embedded HTTP JSON этого поля не задаёт. Независимый `-trusted-proxy` относится к TCP-пиру заголовочной аутентификации и принимает CIDR.

### Запись аудита

`-audit-file /path/events.jsonl` дописывает события по одному на строку. Для вывода в stdout передайте `-audit-file -`. Если параметр опустить, сервер вычислит признак аудита без записи. При ошибке записи решение доступа сохраняется, а диагностика появляется в служебном логе.

Файловый аудит Ranger на JDK 17 с UTF-8 заменяет каждую непарную суррогатную единицу на `?`. Сервер повторяет это для файла и stdout. Поэтому пользователь `x\uD800` и пользователь с именем `x?` могут выглядеть одинаково в JSONL, даже если их права различаются. Символ `�` и корректная пара, например `😀`, записываются без замены. Приложение, которому нужны точные имена для последующей сверки, может передать `audit.NewJSONSink(writer)` в `policystore.Options.Audit`. [Примеры входов и событий](../../testdata/greenplum/audit/README.md)

При включённом аудите отказ по политике с JavaScript записывается с `"result":0`, ID и версией политики и `"reason":"JavaScript execution is disabled"`. У обычного разрешения поле события `reason` равно `null`. [Проверка сервера](../../cmd/ranger-pdp/audit_test.go)

### Email и итоговые группы

При `-convert-email-to-user` повторяющийся `_emailAddress` выбирает последнее посещённое имя при обходе UserStore. На порядок влияют `dedup.strings` и коллизии Java hash. Порядок ключей JSON сам по себе не задаёт результат. В проверенном документе с пользователями `z,a` и общим email включённая дедупликация выбирает `z`, выключенная — `a`. Если записи email нет, используется часть имени перед первым `@`.

Группы Ranger выбираются для итогового имени после его преобразования и email lookup. `-use-ranger-groups` дополняет присланные группы. Одновременный `-use-only-ranger-groups` заменяет их. Уже найденные роли сохраняются при следующих проверках того же access. [Общие входы и профили](../../testdata/greenplum/requestprocessor/principal_mapping.json)

```sh
docker compose run --rm dev go test ./internal/authz -run TestGreenplumPrincipalMapping -count=1
```

При `-disable-tag-policy-evaluation` полная загрузка/восстановление пропускает теговый репозиторий и объявленные в нём enrichers. В Ranger 2.9.0 последующая дельта создания теговой политики может включить её применение. Следующий полный restart с тем же флагом опять её пропустит. Обработчик тегов в определении самого ресурса имеет отдельный жизненный цикл. [Эталонные стадии](../../testdata/greenplum/evaluator-state/tag-repository.json)

Срез `3df4178` поддерживает штатное свойство `ranger.plugin.greenplum.policyengine.option.disable.context.enrichers` через `-disable-context-enrichers`. Оно отключает объявленные обработчики контекста в ресурсном и теговом сервисах. Для одного объявления задаётся `"IsEnabled": "false"` в `enricherOptions`. Сравнение не учитывает регистр и сохраняет пробелы. Значение `"FaLsE"` отключает обработчик. Значение `" false "` оставляет его включённым. Это влияет на теги, пользовательские атрибуты и геолокацию. [Проверка переключений](../../internal/policystore/provider_switch_test.go)

### Фиксированные снимки без автоматических загрузчиков

Оба CLI принимают `-disable-tag-retriever` и `-disable-userstore-retriever`. Они соответствуют свойствам Ranger `ranger.plugin.greenplum.policyengine.option.disable.tag.retriever` и `ranger.plugin.greenplum.policyengine.option.disable.userstore.retriever`. Оба значения по умолчанию — `false`.

При включении флага соответствующий обработчик продолжает обогащать запрос из явно переданного снимка. Автоматическое чтение его источника останавливается. Назначения можно передать через `-tags`, атрибуты через `-userstore` или авторитетный online-файл `-userstore-source-file`. В программном интерфейсе используются `Documents.Tags` и материализованный `Documents.UserStore`. При восстановлении кеша сохраняется происхождение документа. Ранее автоматически полученный документ не становится ручным из-за смены флага.

Следующая команда выбирает ту же маску `301/17` с явно переданными назначениями.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/greenplum_transforms.json -tags docs/examples/transform-tags.json -disable-tag-retriever -disable-userstore-retriever -type datamask < docs/examples/mask.json'
```

Полное отключение обработчиков через `-disable-context-enrichers` или `IsEnabled=false` имеет другую область действия. Эти настройки исключают само объявление обогащения. [Эталон тегов](../../oracle/deltas/TagRetrieverSwitchOracle.java) и [эталон атрибутов](../../oracle/deltas/UserRetrieverSwitchOracle.java) проверяют автоматический источник, пустой или заменённый явный документ и повторный запуск.

## Входная аутентификация

Для заголовка задаются `-user-header` и `-trusted-proxy`. Для JWT — `-jwt-public-key` или `-jwt-jwks`, при необходимости `-jwt-audiences`. Для MIT Kerberos — `-http-principal`, `-http-keytab`, `-http-name-rules`. Порядок методов определяет `-authn`, например `jwt,kerberos`. Пользователь JWT берётся из подтверждённого `sub`. Kerberos-имя проходит Hadoop auth_to_local.

В правилах `-http-name-rules` Ranger при ошибке выхода за границы строки в JDK Pattern возвращает основной компонент Kerberos principal. Например, правило `RULE:[1:$1]s/X(?=Y)\b{g}/x/g` даёт для `XY@PDP.TEST` имя `XY`. Тот же переход проверен для ошибки при сопоставлении условия правила и при подстановке с обратной ссылкой. [Примеры правил и имён](../../testdata/greenplum/kerberos/names.json)

Это отдельные параметры от аутентификации исходящих запросов к Admin. Детали делегирования находятся в [HTTP-контракте](http.md). Тест прямого Kerberos создаёт одноразовый KDC и ключи внутри контейнера.

```sh
docker compose --profile verification run --rm kerberos-test
```

## Диагностика

| Наблюдение | Что проверить |
|---|---|
| CLI не находит файл | Путь `/src` у `dev` и `/data` у runtime-образов, наличие volume |
| `serviceName` не совпадает | Имя в снимке и `-service` |
| HTTP 401 | Метод входа, реальный TCP-пир, ключ/realm/JWT. Admin-параметры входной запрос не аутентифицируют |
| HTTP 403 на permissions/группы | `-delegates`/`-default-delegates` и подтверждённое имя |
| HTTP 503 | Наличие успешно принятого снимка, bootstrap/cache, сообщение удаления сервиса |
| `unsupported…` при установке | Точная настройка/класс/выражение и [границы покрытия](../GREENPLUM-6-COVERAGE.md) |
| Обновление не меняет решения | Ответ 304, версии, сохранённая generation, источник тега/user store, изменённая политика |
| ACL не меняется после роли | Ленивый summary Ranger. См. [семантику ACL](policies.md#почему-acl-отличается-от-авторизации) |

Начинайте с `docker compose --profile pdp logs pdp`, `/health/ready` и `/metrics`. События аудита описывают решения. Счётчики HTTP описывают достигнутые методы. Не считайте число success количеством разрешённых прав.
