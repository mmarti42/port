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

Модуль `sdp_authz` регистрирует на координаторе 11 параметров для опроса Ranger Admin. Их задают в `postgresql.conf`. Для запуска укажите `gp_pdp` в `shared_preload_libraries` и выполните `CREATE EXTENSION gp_pdp` в защищаемой базе. При старте координатора модуль `gp_pdp` сам загружает `sdp_authz.so`.

В таблице `''` означает пустую строку. Изменения параметров с контекстом `postmaster` вступают в силу после перезапуска координатора. Для `sighup` достаточно выполнить `SELECT pg_reload_conf();`.

| Параметр | По умолчанию | Применение | Назначение |
|---|---|---|---|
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

Чтобы проверить значения по умолчанию и узнать, из каких файлов загружены настройки, выполните на координаторе под суперпользователем:

```sql
SELECT name, boot_val, context, sourcefile, sourceline
FROM pg_settings
WHERE split_part(name, '.', 1) = 'sdp_authz'
ORDER BY name;
```

### Обновление конфигурации с прежней сборки

1. Сохраните копии `postgresql.conf`, подключённых файлов и `postgresql.auto.conf`, если он существует.
2. При остановленном координаторе приведите имена параметров Ranger к указанным в таблице, сохранив значения и порядок строк. Если десять параметров уже перенесены, достаточно переименовать параметр адреса в `sdp_authz.ranger_url`. Обновите также шаблоны развёртывания. В Docker-стенде с существующим томом отредактируйте конфигурацию на томе.
3. Установите `gp_pdp.so` и `sdp_authz.so` одной сборки в каталог, который выводит `pg_config --pkglibdir`, а соответствующую библиотеку движка — в `/opt/gp-pdp/libgp_pdp_dsm.so`. Подготовьте эти файлы и конфигурацию на резервном координаторе, если он используется.
4. После запуска координатора запрос к `pg_settings` выше должен вернуть 11 строк. В защищаемой базе выполните `SELECT gp_pdp_dsm_status()::json;` и убедитесь, что появилось поколение политик и `refresh_blocked` равно `false`.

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
