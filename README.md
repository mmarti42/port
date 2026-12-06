# sdp_authz для Greenplum 6

```mermaid
flowchart TB
    ranger["Ranger Admin"]
    client["SQL-клиент"]
    subgraph gp["Greenplum 6 · координатор"]
        worker["bgworker расширения sdpgp-add-auth"]
        dsm[("Разделяемая память (DSM)<br/>правила и имена таблиц")]
        subgraph backend["SQL-бэкенд"]
            hook["Расширение sdpgp-add-auth<br/>ExecutorCheckPerms_hook"]
            pdp["sdp_authz · движок C++"]
            hook -->|проверка права| pdp
            pdp -->|PERMIT или DENY| hook
        end
        spool[("Очередь аудита на диске")]
    end
    kafka["Apache Kafka<br/>топик ranger_audits"]

    ranger -->|снимок в ответ на опрос| worker
    worker -->|публикует скомпилированные правила| dsm
    dsm -->|правила для проверки| pdp
    client -->|SQL-запрос| hook
    hook -.->|событие аудита| spool
    spool -.->|события для отправки| worker
    worker -.->|отправка событий| kafka
```

На схеме `sdpgp-add-auth` — расширение Greenplum (имя для `CREATE EXTENSION` в текущей сборке — `gp_pdp`). Его bgworker опрашивает Ranger Admin и публикует каждое новое поколение политик в DSM. В SQL-бэкенде хук расширения вызывает C++-движок `sdp_authz` для проверки прав. При `PERMIT` выполнение запроса продолжается. При `DENY` хук завершает запрос с ошибкой «недостаточно прав» (`SQLSTATE 42501`). Например, при отказе роли `alice` клиент увидит `sdp_authz denied access for role alice`.

Пунктиром показан путь аудита. Если решение подлежит аудиту, бэкенд записывает событие в дисковую очередь. Затем bgworker отправляет его в Kafka и удаляет из очереди после подтверждения доставки. [Интеграция с GP6](greenplum/dsm-runtime/README.md) · [Протокол аудита Kafka](greenplum/dsm-runtime/kerberos/kafka-results.jsonl)

Встраиваемая библиотека C++17 вычисляет решения ACCESS, DATAMASK и ROWFILTER и возвращает ACL ресурса по готовому снимку `ServicePolicies`. Эталон поведения — Java PDP Apache Ranger 2.9.0. [Интерфейс и ручной запуск](cpp/README.md) · [Соответствия классов Java и C++](cpp/CLASS-MAP.md)

При штатном ответе HTTP 304 воркер сохраняет действующее поколение. Ошибка загрузки или публикации политик закрывает доступ до успешной полной загрузки.

## Проверка в Docker

Из корня репозитория выполните сравнение на одинаковых снимках и запросах в C++ и Java:

```sh
docker compose --profile cpp --profile verification run --rm --build cpp-parity
```

Для проверки через SQL поднимите GP6 с Ranger Admin и запустите драйвер от пользователя `gpadmin`. Драйвер подготавливает политику, проверяет разрешённое чтение и отклонённую запись и меняет политику при открытом соединении.

```sh
docker compose -f greenplum/dsm-runtime/compose.yaml --profile sql --profile build up -d --wait --build ranger-admin gp6
docker compose -f greenplum/dsm-runtime/compose.yaml --profile sql exec -T --user gpadmin gp6 bash -ec '. /usr/local/greenplum-db/greenplum_path.sh && exec python3 /opt/gp-pdp/dsm-tests/verify.py'
```

## Навигация по исходникам

| Каталог | Содержимое |
|---|---|
| [cpp/include/ranger](cpp/include/ranger/) и [cpp/src](cpp/src/) | Публичные классы и реализация движка |
| [greenplum/native](greenplum/native/) и [greenplum/dsm-runtime](greenplum/dsm-runtime/) | SQL-хук, bgworker, обмен через DSM, обновление политик и аудит Kafka |
| [cpp/tests](cpp/tests/) и [oracle](oracle/) | Сравнения с Java и закреплённые классы и тесты Apache Ranger |
| [testdata/apache](testdata/apache/) и [testdata/greenplum](testdata/greenplum/) | Данные исходных тестов и сценарии Greenplum |
| [internal/requestprocessor](internal/requestprocessor/), [internal/geolocation](internal/geolocation/) и [internal/tzdb](internal/tzdb/) | Таблицы Unicode, геоданные и часовые пояса, используемые C++ |

[Руководство по тестированию](docs/agents/verification.md) · [Результаты проверок](docs/status.md) · [Реестр исходников Apache](docs/RANGER-2.9.0-INVENTORY.tsv) · [История прежнего Go-порта](https://github.com/mmarti42/port/tree/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2)
