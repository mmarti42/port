# sdp_authz для Greenplum 6

```mermaid
flowchart TB
    ranger["Ranger Admin"]
    client["SQL-клиент"]
    subgraph gp["Greenplum 6 · координатор"]
        worker["bgworker расширения sdpgp-author"]
        dsm[("Разделяемая память (DSM)<br/>правила и имена таблиц")]
        subgraph backend["SQL-бэкенд"]
            hook["Расширение sdpgp-author<br/>хук"]
            pdp["sdp_authz · движок C++"]
            hook -->|проверка права| pdp
            pdp -->|PERMIT или DENY| hook
        end
    end

    ranger -->|снимок в ответ на опрос| worker
    worker -->|публикует скомпилированные правила| dsm
    dsm -->|правила для проверки| pdp
    client -->|SQL-запрос| hook
```

На схеме `sdpgp-author` — расширение Greenplum (имя для `CREATE EXTENSION` в текущей сборке — `gp_pdp`). Его bgworker опрашивает Ranger Admin и публикует каждое новое поколение политик в DSM. В SQL-бэкенде хук расширения вызывает C++-движок `sdp_authz` для проверки прав.

При `PERMIT` хук разрешает продолжить выполнение запроса. При `DENY` бэкенд возвращает ошибку «недостаточно прав» (`SQLSTATE 42501`).

Разработка аудита приостановлена до уточнения требований. [Описание прототипа](greenplum/dsm-runtime/README.md#доставка-аудита-в-kafka)

Встраиваемая библиотека C++17 вычисляет решения ACCESS, DATAMASK и ROWFILTER и возвращает ACL ресурса по готовому снимку `ServicePolicies`. Эталон поведения — Java PDP Apache Ranger 2.9.0. [Интерфейс и ручной запуск](cpp/README.md) · [Соответствия классов Java и C++](cpp/CLASS-MAP.md)

При штатном ответе HTTP 304 воркер сохраняет действующее поколение. Ошибка загрузки или публикации политик закрывает доступ до успешной полной загрузки.

## Параметры конфигурации Greenplum (GUC)

В сборке с DSM модуль Greenplum `gp_pdp` регистрирует 19 параметров и автоматически загружает `sdp_authz.so`. Этот модуль регистрирует ещё 11 параметров для опроса Ranger. Для запуска укажите `gp_pdp` в `shared_preload_libraries` и выполните `CREATE EXTENSION gp_pdp` в защищаемой базе. Параметры обоих модулей задаются в конфигурации координатора.

В таблицах приведены значения по умолчанию. Обозначение `''` означает пустую строку. После изменения параметра с контекстом `postmaster` требуется перезапуск координатора, а для `sighup` достаточно выполнить `SELECT pg_reload_conf();`.

**Область проверки и подключение к Ranger**

| Параметр | По умолчанию | Применение | Назначение |
|---|---|---|---|
| `gp_pdp.database` | `analytics` | `postmaster` | Точное имя базы, в которой хук проверяет права. |
| `gp_pdp.schema` | `public` | `postmaster` | Точное имя схемы в защищаемой базе. Хук проверяет обращения к таблицам этой схемы. |
| `sdp_authz.ranger_url` | `''` | `postmaster` | Базовый HTTP(S)-адрес Ranger Admin, например `https://ranger.example.org:6182`. Можно включить префикс пути. Путь загрузки политик воркер добавляет сам. |
| `sdp_authz.service` | `gpdb_dev` | `postmaster` | Имя экземпляра сервиса в Ranger Admin. По нему воркер запрашивает и проверяет снимок политик. |
| `sdp_authz.ranger_auth` | `none` | `sighup` | Способ аутентификации HTTP-клиента. `none` — без аутентификации, `basic` — по имени и паролю, `negotiate` — Kerberos через SPNEGO. |
| `sdp_authz.ranger_user` | `''` | `sighup` | Имя пользователя Ranger Admin. Обязательно для `basic`. |
| `sdp_authz.ranger_password` | `''` | `sighup` | Пароль пользователя Ranger Admin для `basic`. |
| `sdp_authz.ranger_principal` | `''` | `sighup` | Клиентский Kerberos principal с realm для доступа к Ranger. Для входа по keytab задайте оба параметра — principal и путь к файлу. |
| `sdp_authz.ranger_keytab` | `''` | `sighup` | Абсолютный путь к клиентскому keytab, доступному воркеру. В режиме `negotiate` при пустых principal и keytab используются учётные данные Kerberos, доступные процессу. |
| `sdp_authz.ranger_ca_file` | `''` | `sighup` | Файл доверенных сертификатов CA для HTTPS-соединения с Ranger. Пустое значение использует хранилище доверия по умолчанию в libcurl. |
| `sdp_authz.ranger_timeout_ms` | `5000` | `sighup` | Таймаут HTTP-запроса к Ranger, включая установление соединения, в миллисекундах. Диапазон 100–120 000. |
| `sdp_authz.refresh_ms` | `1000` | `sighup` | Пауза после завершения опроса Ranger до следующего опроса, в миллисекундах. Диапазон 20–3 600 000. |
| `sdp_authz.ranger_max_bytes` | `67108864` | `sighup` | Максимальный размер тела HTTP-ответа со снимком, в байтах. По умолчанию 64 МиБ, диапазон на GP6 — 1 024–1 073 741 823. |

**Аудит в Kafka** (прототип, по умолчанию выключен)

| Параметр | По умолчанию | Применение | Назначение |
|---|---|---|---|
| `gp_pdp.audit_enabled` | `off` | `sighup` | При `on` SQL-бэкенд отправляет события, подлежащие аудиту, и ждёт подтверждения Kafka. |
| `gp_pdp.audit_kafka_brokers` | `''` | `sighup` | Начальный список брокеров в формате `host:port` через запятую. Нужен для отправки событий. |
| `gp_pdp.audit_kafka_topic` | `ranger_audits` | `sighup` | Топик Kafka, в который SQL-бэкенд отправляет события. |
| `gp_pdp.audit_kafka_timeout_ms` | `2000` | `sighup` | Общий срок ожидания подтверждений для всех событий одной проверки, в миллисекундах. Диапазон 100–120 000. При таймауте SQL-запрос завершается с ошибкой `08006`. |
| `gp_pdp.audit_kafka_security_protocol` | `PLAINTEXT` | `sighup` | Протокол соединения с брокерами. Поддерживаются `PLAINTEXT`, `SSL`, `SASL_PLAINTEXT`, `SASL_SSL`. |
| `gp_pdp.audit_kafka_ca_file` | `''` | `sighup` | Файл доверенных сертификатов CA для проверки TLS-сертификата брокера в режимах `SSL` и `SASL_SSL`. |
| `gp_pdp.audit_kafka_sasl_mechanism` | `GSSAPI` | `sighup` | Механизм для соединений с SASL. Поддерживаются `GSSAPI` (Kerberos), `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`. |
| `gp_pdp.audit_kafka_principal` | `''` | `sighup` | Клиентский principal с realm, от имени которого SQL-бэкенд подключается к Kafka по `GSSAPI`. |
| `gp_pdp.audit_kafka_keytab` | `''` | `sighup` | Абсолютный путь к keytab для этого Kafka principal. Файл должен быть доступен SQL-бэкенду. |
| `gp_pdp.audit_kafka_service_name` | `kafka` | `sighup` | Имя службы в Kerberos principal брокера для `GSSAPI`, например `kafka` в `kafka/broker.example.org@EXAMPLE.ORG`. |
| `gp_pdp.audit_kafka_user` | `''` | `sighup` | Имя пользователя Kafka для `PLAIN` или `SCRAM`. |
| `gp_pdp.audit_kafka_password` | `''` | `sighup` | Пароль пользователя Kafka для `PLAIN` или `SCRAM`. |

**Параметры сборки с Unix-сокетом**

Эти пять параметров зарегистрированы и в сборке с DSM. Их использует только вариант, в котором SQL-бэкенд запрашивает решение у отдельного воркера через Unix-сокет.

| Параметр | По умолчанию | Применение | Назначение |
|---|---|---|---|
| `gp_pdp.policy_file` | `''` | `postmaster` | Путь к файлу полного снимка политик `ServicePolicies`. При пустом значении сокетный воркер читает `gp_pdp.policies.json` из каталога данных координатора. |
| `gp_pdp.roles_file` | `''` | `postmaster` | Путь к файлу снимка ролей Ranger (`RangerRoles`). |
| `gp_pdp.tags_file` | `''` | `postmaster` | Путь к файлу снимка тегов ресурсов (`ServiceTags`). |
| `gp_pdp.userstore_file` | `''` | `postmaster` | Путь к файлу снимка пользователей и групп (`RangerUserStore`). |
| `gp_pdp.timeout_ms` | `2500` | `postmaster` | Таймаут обмена с воркером по Unix-сокету, в миллисекундах. Диапазон 100–60 000. |

На координаторе под суперпользователем можно проверить зарегистрированные параметры, их значения по умолчанию и файл, из которого прочитано действующее значение.

```sql
SELECT name, boot_val, context, sourcefile, sourceline
FROM pg_settings
WHERE split_part(name, '.', 1) IN ('gp_pdp', 'sdp_authz')
ORDER BY name;
```

### Обновление конфигурации с прежней сборки

1. На координаторе старой сборки выполните `SHOW config_file;` и `SHOW data_directory;`. Сохраните копии основного файла, `postgresql.auto.conf` из каталога данных (если он существует) и файлов, подключённых через `include`, `include_if_exists` и `include_dir`. Запрос к `pg_settings` выше укажет источник действующего значения. Проверьте также более ранние записи, которые могли быть переопределены в другом файле.
2. При остановленном координаторе переименуйте параметры во всех конфигурационных файлах, сохранив значения и порядок строк. Если десять параметров опроса Ranger уже перенесены в `sdp_authz.*`, замените только `gp_pdp.ranger_url` на `sdp_authz.ranger_url`. При переходе со сборки, где все параметры имели префикс `gp_pdp.`, смените префикс у всех одиннадцати параметров, отмеченных в таблице как `sdp_authz.*`. Например, `gp_pdp.service = 'gpdb_dev'` станет `sdp_authz.service = 'gpdb_dev'`. Обновите также шаблоны конфигурации. В Docker-стенде с существующим томом исправьте конфигурацию на томе, поскольку скрипт инициализации выполняется только при создании базы.
3. Установите `gp_pdp.so` и `sdp_authz.so` одной сборки в каталог, который возвращает `pg_config --pkglibdir` целевой установки GP6. Установите соответствующий `/opt/gp-pdp/libgp_pdp_dsm.so`. Подготовьте эти файлы и конфигурацию на каждом узле, где загружается модуль, включая резервный координатор, если он используется. При старте `gp_pdp` сам загружает `sdp_authz.so`.
4. После запуска координатора проверьте состав параметров запросом ниже. Столбец `registered` должен содержать 19 для `gp_pdp` и 11 для `sdp_authz`. В защищаемой базе выполните `SELECT gp_pdp_dsm_status()::json;` и убедитесь, что появилось поколение политик и `refresh_blocked` равно `false`.

```sql
SELECT split_part(name, '.', 1) AS module, count(*) AS registered
FROM pg_settings
WHERE split_part(name, '.', 1) IN ('gp_pdp', 'sdp_authz')
GROUP BY 1
ORDER BY 1;
```

## Проверка без Docker

**Движок на Linux.** Для проверки решений по готовым снимкам достаточно компилятора C++17, CMake, Python 3 и библиотек сборки. Из корня репозитория выполните:

```sh
cmake -S cpp -B out/native -DCMAKE_BUILD_TYPE=Release -DRANGER_BUILD_NATIVE_TESTS=ON
cmake --build out/native --parallel 2
(cd out/native && ctest --output-on-failure)
```

CTest проверяет одни и те же решения при чтении политики из JSON и из скомпилированного снимка, а также работу встраиваемого API. Ranger Admin, Greenplum и JDK для этого запуска не требуются. [Зависимости и автономная сборка](cpp/README.md#тесты-движка-на-linux-без-docker)

**Сравнение с Java PDP.** На Linux с JDK 17 и библиотеками Ranger 2.9.0 можно прогнать существующие группы паритета и полное сравнение с эталоном. [Подготовка Java и команды запуска](cpp/tests/README.md)

**Проверка на своём GP6.** Подключитесь обычным `psql` к координатору с установленным расширением и тестовой политикой. Команда ниже ожидает, что `alice` может читать `analytics.public.orders`, а политика 41 запрещает вставку. Подставьте имя координатора, роли, таблицы и ID своей политики.

```sh
PGHOST=gp-coordinator.example.org PGPORT=5432 PGDATABASE=analytics PGUSER=gpadmin \
  psql -X -v test_role=alice -v test_schema=public -v test_table=orders \
    -v deny_policy_id=41 -f greenplum/dsm-runtime/verify-access.sql
```

Тест проверяет разрешённый `SELECT`, отказ `INSERT` с кодом `42501` и ID ожидаемой политики, а также счётчик обращений к движку в текущем SQL-бэкенде. [Подготовка роли и таблицы, пример вывода](greenplum/dsm-runtime/native-test.md)

## Проверка в Docker

Из корня репозитория выполните сравнение на одинаковых снимках и запросах в C++ и Java:

```sh
docker compose --profile cpp --profile verification run --rm --build cpp-parity
```

Для проверки прав поднимите GP6 с Ranger Admin. Драйвер создаёт тестовую политику, проверяет разрешённый `SELECT` и запрещённый `INSERT` от имени `alice` для таблицы `analytics.public.orders`, затем проверяет обновление политик в открытой SQL-сессии.

```sh
docker compose -f greenplum/dsm-runtime/compose.yaml --profile sql --profile build up -d --wait --build ranger-admin gp6
docker compose -f greenplum/dsm-runtime/compose.yaml --profile sql exec -T --user gpadmin gp6 bash -ec '. /usr/local/greenplum-db/greenplum_path.sh && exec python3 /opt/gp-pdp/dsm-tests/verify.py'
```

## Навигация по исходникам

| Каталог | Содержимое |
|---|---|
| [cpp/include/ranger](cpp/include/ranger/) и [cpp/src](cpp/src/) | Публичные классы и реализация движка |
| [greenplum/native](greenplum/native/) и [greenplum/dsm-runtime](greenplum/dsm-runtime/) | Хук, bgworker, обмен через DSM, обновление политик и аудит Kafka |
| [greenplum/native/sdp_authz.c](greenplum/native/sdp_authz.c) | Регистрация параметров опроса Ranger в модуле Greenplum `sdp_authz` |
| [cpp/tests](cpp/tests/) и [oracle](oracle/) | Сравнения с Java и закреплённые классы и тесты Apache Ranger |
| [testdata/apache](testdata/apache/) и [testdata/greenplum](testdata/greenplum/) | Данные исходных тестов и сценарии Greenplum |
| [internal/requestprocessor](internal/requestprocessor/), [internal/geolocation](internal/geolocation/) и [internal/tzdb](internal/tzdb/) | Таблицы Unicode, геоданные и часовые пояса, используемые C++ |

[Руководство по тестированию](docs/agents/verification.md) · [Результаты проверок](docs/status.md) · [Реестр исходников Apache](docs/RANGER-2.9.0-INVENTORY.tsv) · [История прежнего Go-порта](https://github.com/mmarti42/port/tree/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2)
