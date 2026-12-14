# sdp_authz для Greenplum 6

```mermaid
flowchart TB
    ranger["Ranger Admin"]
    client["SQL-клиент"]
    subgraph gp["Greenplum 6 · координатор"]
        worker["bgworker библиотеки sdp_authz"]
        dsm[("Разделяемая память (DSM)<br/>правила и имена таблиц")]
        subgraph backend["SQL-бэкенд"]
            hook["Расширение sdpgp-author<br/>хук"]
            engine["sdp_authz · движок C++"]
            hook -->|sdp_authz_check| engine
            engine -->|PERMIT или DENY| hook
        end
    end

    ranger -->|снимок в ответ на опрос| worker
    worker -->|публикует скомпилированные правила| dsm
    dsm -->|правила для проверки| engine
    client -->|SQL-запрос| hook
```

Расширение `sdpgp-author` собирает сведения о пользователе, операции и объекте из контекста SQL-запроса. Из хука оно вызывает одну функцию библиотеки `sdp_authz.so` — `sdp_authz_check(&request, report_error)`. Библиотека регистрирует GUC, запускает bgworker и управляет DSM. Воркер получает и компилирует политики, а функция проверяет права прямо в вызывающем SQL-бэкенде. В диагностической сборке запросы формирует встроенный тестовый хук. [Заголовок для интеграции](include/sdp_authz.h) · [Сборка, подключение и формат запроса](test/gp6/README.md#подключение-к-своему-расширению)

При `PERMIT` хук разрешает продолжить выполнение запроса. При `DENY` бэкенд возвращает ошибку «недостаточно прав» (`SQLSTATE 42501`).

Проверка прав выполняется локально. При применимой политике со скриптом движок возвращает `DENY` с причиной `JavaScript execution is disabled`. Модуль не отправляет события аудита во внешние системы.

Воркер GP6 принимает только политики ACCESS. Если в снимке есть DATAMASK или ROWFILTER, он отклоняет весь снимок. Внутренний движок C++ поддерживает маски, фильтры и ACL при автономном вызове. Эталон для сравнения — Apache Ranger 2.9.0. [Что исключено из порта и ограничения GP6](docs/OMISSIONS.md) · [Интерфейс C++ и тесты](docs/engine.md) · [Карта классов](docs/CLASS-MAP.md)

При штатном ответе HTTP 304 воркер сохраняет действующее поколение. Ошибка загрузки или публикации политик закрывает доступ до успешной полной загрузки.

## Параметры конфигурации Greenplum (GUC)

Модуль `sdp_authz` регистрирует на координаторе 11 параметров для опроса Ranger Admin. Их задают в `postgresql.conf`. Для своего расширения укажите `sdp_authz` и модуль с хуком в `shared_preload_libraries` и перезапустите координатор.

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

## Сборка sdp_authz.so

Из корня репозитория в Linux с заголовками целевого GP6 выполните команды ниже. Нужны компилятор C++17, CMake ≥ 3.16, Make или Ninja, Python 3, nlohmann/json ≥ 3.11, заголовки Boost.Multiprecision, ICU, libcurl, MIT Kerberos и pkg-config. CMake скачает CCTZ 2.5. Для автономной сборки добавьте `-DFETCHCONTENT_SOURCE_DIR_CCTZ=/путь/к/cctz-2.5` с распакованными исходниками.

```sh
. /usr/local/greenplum-db/greenplum_path.sh
cmake -S . -B out/gp6 -DCMAKE_BUILD_TYPE=Release -DPG_CONFIG="$(command -v pg_config)"
cmake --build out/gp6 --parallel 2
install -m 755 out/gp6/sdp_authz.so "$(pg_config --pkglibdir)/"
install -m 644 include/sdp_authz.h "$(pg_config --includedir-server)/"
```

Сборка создаёт один модуль `sdp_authz.so`. В нём находятся GUC, bgworker, загрузчик Ranger Admin, работа с DSM и проверка политик. Для сборки клиентского расширения используйте `include/sdp_authz.h` и функцию `sdp_authz_check()`. [Подключение через PGXS и пример вызова](test/gp6/README.md#подключение-к-своему-расширению)

Для получения комплекта под GP6 6.27.1 на Ubuntu 22.04 с ICU 70 можно собрать его в Docker. Результат в `out/package` состоит из `sdp_authz.so` и `sdp_authz.h`.

```sh
docker build --target sdp-authz-package --output type=local,dest=out/package .
```

## Проверка без Docker

- [Снимки и тесты в test/pdp](test/pdp/README.md) — 19 проверок CTest, сверка с внешними библиотеками Java и повтор HTTP-запросов к доступному Ranger PDP. Два прогона движка используют один снимок в памяти. Первый читает JSON, второй проверяет восстановление правил из скомпилированного представления, которое читает SQL-бэкенд.
- [SQL-проверка на GP6](test/gp6/native-test.md) — тестовый хук в диагностической сборке, `SELECT` с разрешением и отказ `INSERT` с SQLSTATE `42501`.

## Проверка в Docker

Для испытаний используйте отдельный стенд GP6 с Ranger Admin. Тестовая сборка добавляет хук и диагностические функции в тот же модуль. Драйвер изменяет политику, проверяет решения и смену поколения DSM в открытой сессии. [Подробности проверки](test/gp6/README.md#как-повторить)

```sh
docker compose -f test/gp6/compose.yaml --profile sql up -d --wait --build ranger-admin gp6
docker compose -f test/gp6/compose.yaml --profile sql exec -T --user gpadmin gp6 bash -ec '. /usr/local/greenplum-db/greenplum_path.sh && exec python3 /opt/gp-pdp/dsm-tests/verify.py'
```

## Навигация по исходникам

| Путь | Назначение |
|---|---|
| [include/sdp_authz.h](include/sdp_authz.h) | Публичный C-интерфейс и структуры запроса |
| [src/sdp_authz.c](src/sdp_authz.c) и [src/sdp_authz_request.c](src/sdp_authz_request.c) | GUC, регистрация воркера, проверка и преобразование запроса |
| [src/fetch.c](src/fetch.c) и [src/keytab.c](src/keytab.c) | Опрос Ranger Admin и Kerberos |
| [src/pg_dsm.c](src/pg_dsm.c) и [src/image.cpp](src/image.cpp) | Публикация снимков, работа с DSM и локальными объектами бэкенда |
| [src/ranger](src/ranger/) и [include/ranger](include/ranger/) | Реализация движка и его заголовки. [Карта Java ↔ C++](docs/CLASS-MAP.md) |
| [src/data](src/data/) и [src/tools](src/tools/) | Данные Unicode, геолокации и часовых поясов, встраиваемые в модуль, и генераторы таблиц |
| [test/pdp](test/pdp/), [test/gp6](test/gp6/) и [test/tzdb](test/tzdb/) | Тестовые программы, политики, ожидаемые результаты, эталонные часовые пояса и инструкции |

[Критерии приёмки](docs/acceptance.md) · [Результаты проверок](docs/status.md) · [Реестр исходников Apache](docs/RANGER-2.9.0-INVENTORY.tsv)

## Использование ICU

`sdp_authz.so` динамически связывается с системной библиотекой ICU4C (International Components for Unicode). Движок использует её для обработки Unicode и регулярных выражений в правилах преобразования имён пользователей и групп. В сборке для Greenplum 6 на Ubuntu 22.04 используется ICU 70.1. [Условия ICU 70.1](https://raw.githubusercontent.com/unicode-org/icu/release-70-1/icu4c/LICENSE) · [Уведомления о сторонних компонентах](NOTICE.txt)

<details>
<summary>Уведомление Unicode, Inc. для версий ICU под лицензией Unicode License v3</summary>

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2016-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

SPDX-License-Identifier: Unicode-3.0
```

</details>
