# sdp_authz для Greenplum 6

[Сценарий демо с установленной sdpgp-author](DEMO.md) · [Сборка и установка](#сборка-и-установка) · [Нативные тесты](#нативное-тестирование)

```mermaid
flowchart TB
    ranger["Ranger Admin"]
    client["SQL-клиент"]
    subgraph gp["Greenplum 6 · координатор"]
        subgraph bg["Фоновый процесс"]
            worker["sdpgp-author1.so · bgworker на C"]
            compiler["sdp_authz.so · компиляция политик на C++"]
            worker -->|gp_dsm_compile_snapshots_v2| compiler
            compiler -->|бинарный образ| worker
        end
        dsm[("Разделяемая память (DSM)<br/>правила и имена таблиц")]
        subgraph backend["SQL-бэкенд"]
            hook["sdpgp-author · хук"]
            adapter["sdpgp-author1.so · модуль GP6 на C"]
            engine["sdp_authz.so · движок C++"]
            hook -->|sdp_authz_check| adapter
            adapter -->|gp_dsm_evaluate| engine
            engine -->|решение| adapter
            adapter -->|PERMIT или DENY| hook
        end
    end
    ranger -->|политики, роли, теги и UserStore| worker
    worker -->|публикация| dsm
    dsm -->|образ для проверки| adapter
    client -->|SQL-запрос| hook
```

Внешнее расширение `sdpgp-author` собирает сведения о пользователе, операции и объекте из контекста SQL-запроса. Из хука оно вызывает одну функцию модуля `sdpgp-author1.so` — `sdp_authz_check(&request, report_error)`. В диагностической сборке запросы формирует встроенный тестовый хук. [Заголовок для интеграции](include/sdp_authz.h) · [Подключение и формат запроса](test/gp6/README.md#подключение-к-своему-расширению)

| Файл | Назначение |
|---|---|
| `sdpgp-author1.so` | Модуль Greenplum на C. Регистрирует GUC, запускает bgworker, получает политики из Ranger, управляет DSM и обрабатывает запросы из хука. |
| `sdp_authz.so` | Библиотека C++. В процессе воркера компилирует комплект снимков через `gp_dsm_compile_snapshots_v2`, в SQL-бэкенде проверяет права через `gp_dsm_evaluate`. [Внутренний C-интерфейс](include/image.h). |

При `PERMIT` хук разрешает продолжить выполнение запроса. При `DENY` бэкенд возвращает ошибку «недостаточно прав» (`SQLSTATE 42501`).

Проверка прав выполняется локально. При применимой политике со скриптом движок возвращает `DENY` с причиной `JavaScript execution is disabled`. Модуль не отправляет события аудита во внешние системы.

Воркер GP6 принимает только политики ACCESS. Если в снимке есть DATAMASK или ROWFILTER, он отклоняет весь снимок. Внутренний движок C++ поддерживает маски, фильтры и ACL при автономном вызове. Эталон для сравнения — Apache Ranger 2.9.0. [Что исключено из порта и ограничения GP6](docs/OMISSIONS.md) · [Интерфейс C++ и тесты](docs/engine.md) · [Карта классов](docs/CLASS-MAP.md)

**При обновлении установите обе библиотеки вместе.** По умолчанию воркер загружает политики, роли, назначения тегов и UserStore. Группы берутся только из Ranger. Проверьте [права на скачивание](test/gp6/README.md#источники-ranger) перед перезапуском. При ошибке любого включённого источника доступ закрывается до успешной полной загрузки всего комплекта.

У каждого источника своя версия. Ответ `304` сохраняет его данные. Например, изменение ролей при неизменных политиках создаёт новое поколение DSM.

## Параметры конфигурации Greenplum (GUC)

Модуль `sdpgp-author1.so` регистрирует на координаторе 16 параметров для опроса Ranger Admin. Префикс `sdp_authz.` в `postgresql.conf` сохранён. Укажите `sdpgp-author1` перед расширением с хуком в `shared_preload_libraries` и перезапустите координатор.

В таблице `''` означает пустую строку. Изменения параметров с контекстом `postmaster` вступают в силу после перезапуска координатора. Для `sighup` достаточно выполнить `SELECT pg_reload_conf();`.

| Параметр | По умолчанию | Применение | Назначение |
|---|---|---|---|
| `sdp_authz.ranger_url` | `''` | `postmaster` | Базовый HTTP(S)-адрес Ranger Admin, например `https://ranger.example.org:6182`. Можно включить префикс пути. Путь загрузки политик воркер добавляет сам. |
| `sdp_authz.service` | `gpdb_dev` | `postmaster` | Имя экземпляра сервиса в Ranger Admin. По нему воркер запрашивает и проверяет снимок политик. |
| `sdp_authz.service_def` | `greenplum` | `postmaster` | Ожидаемое имя типа сервиса. Должно совпадать с `serviceDef.name` в `ServicePolicies` с учётом регистра. При несовпадении воркер отклоняет снимок и блокирует доступ. Имя экземпляра в URL по-прежнему задаёт `sdp_authz.service`. |
| `sdp_authz.ranger_auth` | `none` | `sighup` | Способ аутентификации HTTP-клиента. `none` — без аутентификации, `basic` — по имени и паролю, `negotiate` — Kerberos через SPNEGO. |
| `sdp_authz.ranger_user` | `''` | `sighup` | Имя пользователя Ranger Admin. Обязательно для `basic`. |
| `sdp_authz.ranger_password` | `''` | `sighup` | Пароль пользователя Ranger Admin для `basic`. |
| `sdp_authz.ranger_principal` | `''` | `postmaster` | Клиентский Kerberos principal с realm для доступа к Ranger. Для входа по keytab задайте и principal, и путь к файлу. |
| `sdp_authz.ranger_keytab` | `''` | `sighup` | Абсолютный путь к клиентскому keytab. Смена пути применяется после `pg_reload_conf()`. Замену файла по тому же пути воркер обнаружит при следующем опросе. При пустых principal и keytab в режиме `negotiate` используются учётные данные процесса. |
| `sdp_authz.ranger_ca_file` | `''` | `sighup` | Файл доверенных сертификатов CA для HTTPS-соединения с Ranger. Пустое значение использует хранилище доверия по умолчанию в libcurl. |
| `sdp_authz.ranger_timeout_ms` | `5000` | `sighup` | Таймаут HTTP-запроса к Ranger, включая установление соединения, в миллисекундах. Диапазон 100–120 000. |
| `sdp_authz.ranger_roles` | `on` | `sighup` | Загружать роли Ranger, включая вложенные роли и назначения пользователям и группам. |
| `sdp_authz.ranger_tags` | `on` | `sighup` | Загружать назначения тегов объектам из `ServiceTags`. Теговые политики приходят с `ServicePolicies`. |
| `sdp_authz.ranger_userstore` | `on` | `sighup` | Загружать `RangerUserStore`. При `off` группы берутся из каталогов GP6 независимо от `group_source`. |
| `sdp_authz.group_source` | `ranger` | `sighup` | При включённом UserStore значение `ranger` использует только группы Ranger, `merge` объединяет их с группами GP6, `greenplum` оставляет только группы GP6. Если в режиме `ranger` у пользователя нет записи, список его групп пуст. |
| `sdp_authz.refresh_ms` | `1000` | `sighup` | Пауза между циклами опроса Ranger в миллисекундах. Диапазон 20–3 600 000. Воркер [переиспользует соединение](test/gp6/README.md#соединение-с-ranger) и при обрыве передачи делает одну попытку без паузы. |
| `sdp_authz.ranger_max_bytes` | `67108864` | `sighup` | Максимальный размер распакованного тела каждого HTTP-ответа, в байтах. По умолчанию 64 МиБ, диапазон на GP6 — 1 024–1 073 741 823. |

## Сборка и установка

На Linux нужны CMake ≥ 3.16 и Make или Ninja. Обе библиотеки собираются без Python, JDK и доступа к сети при установленных зависимостях.

| Цель | Зависимости для сборки |
|---|---|
| `sdp_authz` | Компилятор C++17, nlohmann/json ≥ 3.11 и ICU4C ≥ 60.3 с библиотеками `i18n`, `uc` и `data`. Заголовки GP6 не нужны. |
| `sdpgp-author1` | Компилятор C, заголовки и `pg_config` целевого Greenplum 6, libcurl, MIT Kerberos, pkg-config и собранная `sdp_authz.so`. |

### Сборка обеих библиотек

Из корня проекта выполните

```sh
. /usr/local/greenplum-db/greenplum_path.sh
cmake -S . -B out/gp6 -DCMAKE_BUILD_TYPE=Release -DPG_CONFIG="$(command -v pg_config)"
cmake --build out/gp6 --parallel 2
./test/run-native.sh --module out/gp6
```

### Раздельная сборка

Обе библиотеки можно собрать на Rocky Linux 8 штатными GCC и G++ 8.5.0. Если движок уже собран на другой машине, скопируйте `sdp_authz.so` и укажите путь к нему во втором шаге.

```sh
cmake -S . -B out/engine -DCMAKE_BUILD_TYPE=Release \
  -DSDP_AUTHZ_BUILD_GP6=OFF \
  -DCMAKE_CXX_COMPILER=/usr/bin/g++
cmake --build out/engine --parallel 2

. /usr/local/greenplum-db/greenplum_path.sh
cmake -S . -B out/gp6 -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=/usr/bin/gcc -DPG_CONFIG="$(command -v pg_config)" \
  -DSDP_AUTHZ_ENGINE_LIBRARY="$PWD/out/engine/sdp_authz.so"
cmake --build out/gp6 --parallel 2
./test/run-native.sh --module out/gp6
```

Во втором шаге CMake копирует готовую `sdp_authz.so` в `out/gp6` и собирает только C-код. Компилятор C++ и заголовки ICU и nlohmann/json на этом шаге не требуются. Готовый движок должен экспортировать `gp_dsm_compile_snapshots_v2`. При смене режима сборки используйте чистый каталог. Если движок собран на другой машине, проверьте совместимость архитектуры, glibc, libstdc++ и ICU с координатором.

### Установка на координатор

**При обновлении с прежней сборки** остановите тестовый кластер перед заменой загруженных библиотек. Прежняя `sdp_authz.so` содержала модуль GP6. Теперь это имя принадлежит движку. Замените `sdp_authz` на `sdpgp-author1` в `shared_preload_libraries`, пересоберите внешнее расширение с новой зависимостью и обновите диагностические SQL-функции, если используете их.

```sh
install -m 755 out/gp6/sdp_authz.so out/gp6/sdpgp-author1.so "$(pg_config --pkglibdir)/"
install -m 644 include/sdp_authz.h "$(pg_config --includedir-server)/"
```

Установите обе библиотеки рядом. `sdpgp-author1.so` находит `sdp_authz.so` через `$ORIGIN`. В `shared_preload_libraries` из этой пары укажите только `sdpgp-author1`. [Подключение через PGXS и пример вызова](test/gp6/README.md#подключение-к-своему-расширению)

Для политик с расписаниями согласуйте `TZ` и версию данных часовых поясов ICU с JVM Ranger. На стенде в `ICU_TIMEZONE_FILES_DIR` задан каталог с правилами IANA 2026e. [Настройка и проверка часовых поясов](test/tzdb/README.md)

Чтобы подготовить комплект для переноса на другую машину, после `cmake --build` выполните команду ниже. В `out/package` появятся `lib/sdp_authz.so`, `lib/sdpgp-author1.so`, `include/sdp_authz.h` и `share/doc/sdp_authz/README.md` с [уведомлениями о сторонних компонентах](#уведомления-о-сторонних-компонентах).

```sh
cmake --install out/gp6 --prefix "$PWD/out/package"
```

## Нативное тестирование

На Linux запустите [test/run-native.sh](test/run-native.sh) из корня проекта. Для базовой проверки нужны CMake ≥ 3.16, Make или Ninja, компилятор C++17, Python 3, nlohmann/json ≥ 3.11 и ICU4C ≥ 60.3. Скрипт собирает тестовые программы в `out/pdp` и запускает CTest. Сетевые сервисы и заголовки GP6 для этого не требуются.

```sh
./test/run-native.sh
```

| Режим | Что проверяет |
|---|---|
| Без аргументов | 19 тестов движка. Одни и те же решения проверяются на JSON и скомпилированных политиках. |
| `--runtime` | Ещё четыре теста. Проверяются образ DSM, HTTP, совместное обновление четырёх снимков и переподключение при обновлении TGT. |
| `--java` | Сверка с Java Ranger 2.9.0 при наличии JDK 17 и JAR. Можно сочетать с `--runtime`. |
| `--module out/gp6` | Проверка состава релизной пары, экспортируемых функций, зависимостей и пути загрузки с помощью `readelf` и `nm`. |
| `--gp6 alice public orders 41` | Только SQL на подготовленном GP6. Ожидаются разрешение `SELECT` и запрет `INSERT` по политике 41. Подставьте свою роль, схему, таблицу и ID политики. |
| `--gp6-faults` | Только на выделенном локальном GP6 с имитатором Ranger. Проверяются обновление DSM, ошибки загрузки и восстановление доступа. |

Для запуска [106 оригинальных JUnit-тестов Apache Ranger 2.9.0](test/pdp/README.md#оригинальные-тесты-apache-ranger) выполните `python3 test/pdp/run_junit.py --download`. При повторном запуске опустите `--download`. Эта проверка выполняет только Java-код.

[Зависимости и сверка с Java](test/pdp/README.md) · [Подготовка GP6 и запуск через psql](test/gp6/native-test.md). При ошибке сборки или проверки скрипт завершается с ненулевым кодом.

## Навигация по исходникам

| Путь | Назначение |
|---|---|
| [include/sdp_authz.h](include/sdp_authz.h) | Функция `sdp_authz_check()` для хука и структуры запроса |
| [include/image.h](include/image.h) и [include/access_result.h](include/access_result.h) | Граница между C-модулем GP6 и движком C++ |
| [src/sdp_authz.c](src/sdp_authz.c) и [src/sdp_authz_request.c](src/sdp_authz_request.c) | GUC, регистрация воркера, проверка и преобразование запроса |
| [src/fetch.c](src/fetch.c) и [src/keytab.c](src/keytab.c) | Опрос Ranger Admin и Kerberos |
| [src/refresh.c](src/refresh.c) и [include/snapshots.h](include/snapshots.h) | Независимые версии, подготовка общего образа и обновление кеша после публикации. |
| [src/pg_dsm.c](src/pg_dsm.c) и [src/image.cpp](src/image.cpp) | Публикация снимков, работа с DSM и локальными объектами бэкенда |
| [src/engine](src/engine/) и [include/engine](include/engine/) | Реализация движка и его заголовки. [Карта Java ↔ C++](docs/CLASS-MAP.md) |
| [src/data](src/data/) | [Готовые таблицы](src/data/tables/) Unicode и часовых поясов JDK, исходные данные и [инструкция по их обновлению](docs/engine.md#обновление-таблиц) |
| [test/pdp](test/pdp/), [test/gp6](test/gp6/) и [test/tzdb](test/tzdb/) | Тестовые программы, политики, ожидаемые результаты, эталонные часовые пояса и инструкции |

[Критерии приёмки](docs/acceptance.md) · [Результаты проверок](docs/status.md) · [Реестр исходников Apache](docs/RANGER-2.9.0-INVENTORY.tsv)

## Использование ICU

`sdp_authz.so` динамически связывается с ICU4C (International Components for Unicode). Движок использует её для обработки Unicode, регулярных выражений, календарных расписаний и условий по времени суток. Минимальная версия ICU4C для сборки — 60.3. Если установлено несколько версий, задайте [`ICU_ROOT`](https://cmake.org/cmake/help/latest/module/FindICU.html) и используйте новый каталог сборки.

На координаторе GP6 должны быть доступны библиотеки той же основной версии ICU, с которой собран модуль. Например, для сборки с ICU 60.3 нужны библиотеки `.so.60`. При переходе на другую основную версию пересоберите модуль. [Условия ICU 60.3](https://raw.githubusercontent.com/unicode-org/icu/release-60-3/icu4c/LICENSE) · [Условия ICU 70.1](https://raw.githubusercontent.com/unicode-org/icu/release-70-1/icu4c/LICENSE)

<details>
<summary>Уведомление Unicode, Inc. для ICU и тестовых данных ICU под лицензией Unicode License v3</summary>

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

## Уведомления о сторонних компонентах

<details>
<summary>Apache Ranger</summary>

```text
Apache Ranger
Copyright 2014-2025 The Apache Software Foundation

This product includes software developed at The Apache Software Foundation (http://www.apache.org/).
This product includes software developed by Spring Security Project (http://www.springframework.org/security)
This product includes Azure/azure-sdk-for-java (https://github.com/Azure/azure-sdk-for-java/blob/master/LICENSE.txt ), Copyright (c) 2015 Microsoft.
```

</details>

<details>
<summary>Unicode Character Database 13.0.0</summary>

```text
Unicode Character Database 13.0.0
=================================

UNICODE, INC. LICENSE AGREEMENT - DATA FILES AND SOFTWARE

See Terms of Use for definitions of Unicode Inc.'s
Data Files and Software.

NOTICE TO USER: Carefully read the following legal agreement.
BY DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING UNICODE INC.'S
DATA FILES ("DATA FILES"), AND/OR SOFTWARE ("SOFTWARE"),
YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT.
IF YOU DO NOT AGREE, DO NOT DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE
THE DATA FILES OR SOFTWARE.

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2020 Unicode, Inc. All rights reserved.
Distributed under the Terms of Use in https://www.unicode.org/copyright.html.

Permission is hereby granted, free of charge, to any person obtaining
a copy of the Unicode data files and any associated documentation
(the "Data Files") or Unicode software and any associated documentation
(the "Software") to deal in the Data Files or Software
without restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, and/or sell copies of
the Data Files or Software, and to permit persons to whom the Data Files
or Software are furnished to do so, provided that either
(a) this copyright and permission notice appear with all copies
of the Data Files or Software, or
(b) this copyright and permission notice appear in associated
Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT OF THIRD PARTY RIGHTS.
IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS
NOTICE BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL
DAMAGES, OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE,
DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THE DATA FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder
shall not be used in advertising or otherwise to promote the sale,
use or other dealings in these Data Files or Software without prior
written authorization of the copyright holder.
```

</details>

<details>
<summary>nlohmann/json</summary>

```text
nlohmann/json
=============

MIT License

Copyright (c) 2013-2022 Niels Lohmann

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

</details>

<details>
<summary>Apache License 2.0 и уведомления о компонентах Apache Ranger</summary>

```text
Apache License 2.0 and upstream Apache Ranger notices
=====================================================

                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.


APACHE RANGER SUBCOMPONENTS:

The Apache Ranger project contains subcomponents with separate copyright
notices and license terms. Your use of the source code for the these
subcomponents is subject to the terms and conditions of the following
licenses.

-----------------------------------------------------------------------
 The MIT License
-----------------------------------------------------------------------

The Apache Ranger project bundles the following files under the MIT License:

This product includes jQuery (http://jquery.org ), Copyright © 2014, John Resig.
This product includes jQuery UI (http://jqueryui.com ), Copyright © 2013 jQuery Foundation.
This product includes Backbone (http://backbonejs.org ), Copyright © 2010-2014 Jeremy Ashkenas, DocumentCloud.
This product includes underscore (http:underscorejs.org ), Copyright © 2009-2014 Jeremy Ashkenas, DocumentCloud and Investigative Reporters & Editors.
This product includes Azure/azure-sdk-for-java (https://github.com/Azure/azure-sdk-for-java/blob/master/LICENSE.txt ), Copyright (c) 2015 Microsoft.
This product includes Backbone.Marionette (http://marionettejs.com/ ) Copyright (c)2013 Derick Bailey, Muted Solutions, LLC.
This product includes Backbone.Wreqr (http://marionettejs.com/ ) Copyright ©,2012 Derick Bailey, Muted Solutions, LLC.
This product includes Backbone.BabySitter (http://marionettejs.com/ ), Copyright ©2013 Derick Bailey, Muted Solutions, LLC.
This product includes Backbone fetch cache (https://github.com/mrappleton/backbone-fetch-cache ), Copyright © 2012-2013 Andrew Appleton.
This product includes Backbone-forms (https://github.com/powmedia/backbone-forms ), Copyright © 2013 Charles Davison.
This product includes Backbone localStorage Adapter v1.1.7 (http://documentup.com/jeromegn/backbone.localStorage ), Copyright © 2010 Jerome Gravel-Niquet.
This product includes Backbone.BootstrapModal (https://github.com/powmedia/backbone.bootstrap-modal ), Copyright © 2013 Charles Davison.
This product includes X-editable - v1.5.0 (http://vitalets.github.io/x-editable/ ), Copyright © 2013 Vitaliy Potapov;
This product includes backgrid 0.3.5 (http://backgridjs.com/ ), Copyright © 2014 Jimmy Yuen Ho Wong and contributors.
This product includes backgrid-paginator (http://github.com/wyuenho/backgrid ), Copyright © 2013 Jimmy Yuen Ho Wong and contributors.  This product includes backgrid-filter (http://github.com/wyuenho/backgrid ), Copyright © 2013 Jimmy Yuen Ho Wong and contributors.
This product includes backbone-pageable 1.3.2 (http://github.com/wyuenho/backbone-pageable ), Copyright © 2013 Jimmy Yuen Ho Wong.
This product includes jQuery Cookie Plugin v1.4.0 (https://github.com/carhartl/jquery-cookie ), Copyright 2013 Klaus Hartl
This product includes jQuery Toggles v2.0.4 (http://simontabor.com/labs/toggles ), Copyright 2013 Simon Tabor.
This product includes jQuery UI Tag-it! (http://aehlke.github.com/tag-it/ ), Copyright 2011, Levy Carneiro Jr.
This product includes bootbox.js v3.3.0 (http://bootboxjs.com/ ), Copyright © 2011-2014 by Nick Payne.
This product includes moment.js (http://moment.js ), Copyright © 2011-2014 Tim Wood, Iskren Chernev, Moment.js contributors.
This product includes Globalize (http://github.com/jquery/globalize ), Copyright Software Freedom Conservancy, Inc. Globalize license applies to all files under globalize including globalize/generator.
This product includes RequireJS 2.1.8 (https://github.com/requirejs/requirejs ), Copyright (c) 2010-2012, The Dojo Foundation All Rights Reserved.
This product includes Handlebars.js (http://handlebarsjs.com/ ), Copyright © 2011-2016 by Yehuda Katz.
This product includes Font Awesome 3.2.1 (http://fontawesome.io/ ) by Dave Gandy
This product includes Qunit(https://qunitjs.com/ ) Copyright (c) 2011 John Resig, Jörn Zaefferer
This product includes jQuery Migrate-v1.1.1 (https://plugins.jquery.com/migrate/ ) Copyright 2005, 2013 jQuery Foundation, Inc. and other contributors
This product includes bootstrap v2.3.2 (http://getbootstrap.com/ - MIT License) Copyright 2013 Twitter, Inc.
This product includes Block UI v1.1.1 (https://github.com/dreamerslab/jquery.msg/ - MIT License) Copyright 2011, Ben Lin.
This product includes Sizzle (http://sizzlejs.com/ ), Copyright 2005, 2013 jQuery Foundation, Inc. and other contributors
This product includes ES5 15.5.4.20 (https://github.com/kriskowal/es5-shim ), Copyright 2009, 2010 Kristopher Michael Kowal.
This product includes PURE CSS GUI ICONS 1.0.1(http://nicolasgallagher.com/pure-css-gui-icons/ - Dual licensed under MIT and GNU GPLv2), by Nicolas Gallagher
This product includes libpam4j 1.8 (https://github.com/kohsuke/libpam4j ), Copyright Kohsuke Kawaguchi.
This product bundles VisualSearch.js 0.4.0 (http://documentcloud.github.io/visualsearch/docs/visualsearch.html ), © 2011 Samuel Clay, @samuelclay, DocumentCloud Inc.
This product bundles gethostname4j 0.0.2 (https://github.com/mattsheppard/gethostname4j ), Copyright (c) 2017 Matt Sheppard.


All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.


-----------------------------------------------------------------------
 The WTFPL License
-----------------------------------------------------------------------

This product includes Require.js Handlebars Plugin (https://github.com/SlexAxton/require-handlebars-plugin - WTFPL + requirejs + handlebars), Copyright © 2011-2014 by Yehuda Katz.

 Full License information is available at http://www.wtfpl.net/about/

 DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE
                    Version 2, December 2004

 Copyright (C) 2004 Sam Hocevar <sam@hocevar.net>

 Everyone is permitted to copy and distribute verbatim or modified
 copies of this license document, and changing it is allowed as long
 as the name is changed.

            DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE
   TERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION

  0. You just DO WHAT THE FUCK YOU WANT TO.

-----------------------------------------------------------------------
 BSD license
-----------------------------------------------------------------------
This product includes Easing Functions in jQuery UI v1.10.3 (http://www.robertpenner.com/easing - BSD License), Copyright © 2001 by Robert Penner.
This product includes Esprima (https://github.com/jquery/esprima - BSD License), Copyright (c) jQuery Foundation, Inc. and Contributors, All Rights Reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
Redistributions in binary form must reproduce the above copyright notice, this list
of conditions and the following disclaimer in the documentation and/or other materials
provided with the distribution.
Neither the name of the author nor the names of contributors may be used to endorse or
promote products derived from this software without specific prior written permission.
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
OF THE POSSIBILITY OF SUCH DAMAGE.
------------------------------------------------------------------------------------------------------------------------------------------
```

</details>
