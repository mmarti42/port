# Проверка политик без Docker

Все команды выполняются из корня репозитория. Тесты можно собрать без модуля `sdpgp-author1.so` и заголовков Greenplum. Выберите проверку по доступному окружению.

| Что есть на машине | Что запускать |
|---|---|
| Компилятор C++17 и зависимости движка | [CTest на сохранённых политиках](#локальные-тесты-движка) |
| Дополнительно компилятор C, libcurl, MIT Kerberos и заголовки Python | [C API образа DSM и HTTP-клиент](#образ-dsm-и-http-клиент) |
| Дополнительно JDK 17 и JAR Ranger 2.9.0 | [Сравнение с Java](#сравнение-с-java) |
| Python 3 и JDK 17, без сборки C++ | [Оригинальные тесты Apache Ranger](#оригинальные-тесты-apache-ranger) |
| Доступный HTTP-сервис Ranger PDP с тестовыми данными | [Проверку REST API](#проверка-rest-api) |

## Локальные тесты движка

Нужны CMake ≥ 3.16, Make или Ninja, Python 3, компилятор C++17, nlohmann/json ≥ 3.11 и ICU4C ≥ 60.3 для разработки. CTest и `verify.sh` используют [данные часовых поясов ICU 2026e](../tzdb/README.md) из репозитория.

```sh
./test/run-native.sh
```

Скрипт находит исходники относительно собственного пути. Он вызывает CMake для `test/pdp` в режиме `Release` и запускает `ctest --output-on-failure`. Каталог сборки задаёт `BUILD_DIR` (по умолчанию `out/pdp` в корне проекта), число параллельных заданий сборки — `CMAKE_BUILD_PARALLEL_LEVEL` (по умолчанию 2). Например, `BUILD_DIR=/tmp/sdp-check CMAKE_BUILD_PARALLEL_LEVEL=4 ./test/run-native.sh`. Пакеты скрипт не устанавливает.

Ожидаются 19 успешных тестов. `pdp.embed` проверяет вызов C++ API. Девять наборов проверяются двумя способами.

- `pdp.json.*` загружают правила из JSON и сразу вычисляют решения.
- `pdp.compiled.*` берут тот же снимок, выполняют `freeze()` и сериализацию в CBOR, затем `thaw()` и проверку. Буфер и таблица имён находятся в оперативной памяти. Этот путь моделирует чтение нового поколения DSM. Реальную публикацию DSM проверяет [стенд GP6](../gp6/README.md).

Для одного набора выполните `(cd out/pdp && ctest -R greenplum_access --output-on-failure)`. В [greenplum_access.json](greenplum/greenplum_access.json) политика 101 версии 7 разрешает пользователю `alice` чтение `analytics.public.orders` и запрещает вставку.

## Образ DSM и HTTP-клиент

Дополнительно нужны компилятор C, pkg-config, libcurl, MIT Kerberos с GSSAPI и Python ≥ 3.8 с заголовками и библиотеками для разработки. На Debian 12 это пакеты `gcc pkg-config libcurl4-openssl-dev libkrb5-dev python3-dev` поверх зависимостей движка.

```sh
./test/run-native.sh --runtime
```

К базовым тестам добавятся ещё четыре. [runtime.image](../gp6/image_test.py) проверяет сборку, чтение и повреждения образа DSM на [тестовом снимке](gp6/policies.json). [runtime.fetch](../gp6/fetch_test.py) проверяет повторное использование соединения для HTTP 200 и 304, переподключение после закрытия сокета, отбрасывание неполного ответа, ограничения размера, таймауты и смену аутентификации. Сервер слушает случайный порт `127.0.0.1` до конца теста. Проверки используют исполняемый файл `gp6/test-python` из каталога сборки. Он связан с собранной `sdp_authz.so` и содержит тот же HTTP-клиент на C, что и модуль `sdpgp-author1.so`. Запускать GP6 и Ranger не требуется.

[runtime.refresh](../gp6/refresh_test.py) запускает на `127.0.0.1` четыре эндпоинта Ranger. Тест использует тот же код опроса и компиляции, что и bgworker. Проверяет изменение ролей, тегов и групп при неизменных политиках, независимые версии и время активации, переключение источников, ошибку в конце цикла и восстановление по полному комплекту. Вместе с базовыми проверками ожидается 23 успешных теста.

[runtime.keytab_refresh](../gp6/src/keytab_refresh.c) проверяет, когда клиент должен закрыть соединение. Отдельная тестовая программа подменяет часы и выдачу TGT, поэтому KDC не требуется. При плановом обновлении TGT соединение сохраняется. Смена principal и изменение keytab требуют нового соединения.

## Сравнение с Java

Запуск с `--java` включает сборку и базовые тесты. Скрипт использует локальные JAR Apache Ranger и запускается без сервера PDP. Он сравнивает одни и те же политики, запросы и время с Java в обоих режимах загрузки. Нужны `java`, `javac`, `sha256sum` и Python 3. Для воспроизведения календарных и Unicode-проверок используйте OpenJDK 17.0.21+9 с tzdata 2026e.

Если установлено несколько JDK, выберите эталонный перед запуском. Подставьте его локальный путь и проверьте версию.

```sh
export JAVA_HOME=/opt/jdk-17.0.21+9
export PATH="$JAVA_HOME/bin:$PATH"
java -version
```

Для Java возьмите целиком каталог `ews/webapp/WEB-INF/lib` из дистрибутива Ranger Admin 2.9.0. Достаточно распакованного дистрибутива. Сам Ranger Admin и кластер Greenplum для сверки не требуются. Укажите путь к каталогу и подготовьте JUnit и Hamcrest из Maven Central.

```sh
export RANGER_ADMIN_LIB=/opt/ranger/ranger-2.9.0-admin/ews/webapp/WEB-INF/lib
export RANGER_PARITY_LIB="$PWD/out/ranger-parity-lib"
mkdir -p "$RANGER_PARITY_LIB"
for artifact in \
    junit/junit/4.13.2/junit-4.13.2.jar \
    org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar
do
    curl -fsSL "https://repo.maven.apache.org/maven2/$artifact" -o "$RANGER_PARITY_LIB/${artifact##*/}" || exit 1
done
```

JAR-файлы можно принести на тестовую машину заранее. Скрипт проверяет SHA-256 JUnit, Hamcrest, двух исходных классов Apache, оригинальных тестовых данных и ресурсов часовых поясов ICU. Для применимого JavaScript проверяется `DENY` с причиной `JavaScript execution is disabled`. При подготовке смешанных снимков Java-эталон может сообщить, что движок JavaScript недоступен. Контроль проверяют по коду выхода и числу расхождений.

Сначала можно проверить только пользователей и группы. Затем выполните полный прогон.

```sh
RANGER_CPP_PARITY_SUITE=subjects ./test/run-native.sh --java
./test/run-native.sh --java
```

Для отдельной проверки токенов выполните `RANGER_CPP_PARITY_SUITE=tokens ./test/run-native.sh --java`. В обоих режимах загрузки поддерживаемые значения сравниваются с Java. Проверки отказа для числовых подстановок выводятся отдельно в строке `resource-tokens/numeric` и не входят в число совпадений с Java.

При полном прогоне в каждом режиме ожидаются 28 539 совпавших решений, 290 совпавших ACL, 10 474 отказа для числовых токенов, `Mismatches: 0` и код выхода 0. Отдельно проверяются 260 отказов на JavaScript и 9 ACL со скриптами, а также календари, преобразования имён и работа API из нескольких потоков. Из сравнения регистра исключены локали с языком `th`. [Отличия от Apache Ranger](../../docs/OMISSIONS.md)

## Оригинальные тесты Apache Ranger

[run_junit.py](run_junit.py) запускает 106 выбранных тестов исходной Java-реализации Apache Ranger 2.9.0. Для проверки решений порта используйте отдельно [сравнение с Java](#сравнение-с-java). Эти два прогона независимы. Оба обходятся без работающего сервера PDP, GP6 и Ranger Admin.

На Linux нужны Python 3.8+ и JDK 17 с `java` в `PATH`. Для первого прогона разрешите скрипту скачать недостающие зависимости и данные.

```sh
python3 test/pdp/run_junit.py --download
```

Скрипт загружает 56 тестовых JAR из Maven Central и 11 недостающих ресурсов из фиксированной ревизии Apache Ranger. Кеш `out/ranger-junit/` занимает около 120 МиБ. Его можно целиком перенести в одноимённый каталог на другой машине. Для повторного запуска без скачивания достаточно одной команды.

```sh
python3 test/pdp/run_junit.py
```

Каждый запуск проверяет SHA-256 по [списку зависимостей](junit-libs.sha256) и [реестру исходников и данных](../../docs/RANGER-2.9.0-INVENTORY.tsv), компилирует исходные тесты во временном каталоге и проверяет количество тестов и отсутствие пропусков в отчётах JUnit. При успехе код выхода равен нулю, в журнале присутствуют четыре строки `PASS`.

| Набор | Тестов | Что проверяют |
|---|---:|---|
| [`authz-api`](upstream/pdp/src/TestAuthorizerFactory.java) | 16 | Выбор реализации авторизации, ошибки API и разбор имён ресурсов |
| [`authz-embedded`](upstream/embedded/TestEmbeddedAuthorizer.java) | 12 | [Конфигурация](upstream/pdp/src/TestRangerAuthzConfig.java) и встроенный авторизатор на данных Hive и S3 |
| [`pdp`](upstream/pdp/src/) | 26 | REST, фильтры, аутентификация, конфигурация, статус и статистика PDP |
| [`TestPolicyEngine`](reference/TestPolicyEngine.java) | 52 | Проверки движка политик из `agents-common` на оригинальных данных Ranger |

Тесты запускаются в отдельных JVM. `TestAuthorizerFactory` проверяет в том числе отсутствие встроенного провайдера, поэтому `authz-api` выполняется без `authz-embedded` и `ranger-pdp` в classpath. GraalJS нужен только оригинальному `TestPolicyEngine`. В библиотеках GP6 исполнения JavaScript нет.

В тестах Hive можно увидеть `ERROR ... /test_hive/dev_hive_roles.json: resource not found`. Такого файла нет в [исходных данных Ranger 2.9.0](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-embedded/src/test/resources/test_hive). Скрипт оставляет исходные данные без изменений. Сверяйте результат с отчётом JUnit и кодом выхода.

## Проверка REST API

Когда будет доступен отдельный Ranger PDP, можно повторить 180 HTTP-запросов к нему. Потребуются Python 3 и `curl`. Используйте изолированный тестовый экземпляр с сервисом `gpdb_dev` типа `greenplum`.

1. Загрузите [policies.json](greenplum/object-rights-http/policies.json) и [roles.json](greenplum/object-rights-http/roles.json) в источник политик этого экземпляра. Для `EmbeddedResourcePolicySource` это файлы `gpdb_dev.json` и `gpdb_dev_roles.json` в его каталоге ресурсов. Для пустых `gpdb_dev_tag.json` и `gpdb_dev_userstore.json` используйте `{"serviceName":"gpdb_dev"}`. Сохраните ID и версии из снимка.
2. Обеспечьте вызывающему пользователю `delegate` право выполнять запросы от имени пользователей из набора. Для этого в конфигурации тестового PDP используется `ranger.pdp.service.gpdb_dev.delegation.users=delegate`. Подготовьте файл параметров curl с аутентификацией и настройками TLS для своего стенда.
3. Передайте базовый адрес сервиса PDP вплоть до префикса, предшествующего `/authz/v1`. Если параметры curl уже заданы окружением, опустите `--curl-config`.

```sh
python3 test/pdp/verify_http.py https://pdp.example.org --curl-config "$HOME/.config/ranger/pdp.curl"
```

Проверка отправляет тела из [http.json](greenplum/object-rights-http/http.json) и сравнивает статус, тип содержимого и весь JSON ответа. Набор включает 132 вызова `authorize`, 24 `authorizeMulti` и 24 `permissions`. При первом несовпадении скрипт завершится с именем кейса. При успехе он выведет `Ranger PDP: 180 HTTP cases passed`.

## Файлы

- [greenplum](greenplum/) — снимки, роли, теги, запросы и контрольные ответы. [apache](apache/) — исходные данные Apache. Контрольные суммы находятся в [upstream-fixtures.sha256](upstream-fixtures.sha256).
- [gp6](gp6/) — снимок для тестов DSM. [examples](examples/) — отдельные запросы.
- [java](java/) и [reference](reference/) — компараторы и необходимые тестовые классы Java. [upstream](upstream/) содержит дополнительные исходные тесты Apache и архивные данные. Их полный исторический стенд сохранён в [ревизии 7bb4d11](https://github.com/mmarti42/port/tree/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30). Команды из старых отчётов о генерации относятся к прежним ревизиям.
- [test/pdp/src](src/) — тестовые программы C++. [src/engine](../../src/engine/) — тот же код обработки политик, который входит в `sdp_authz.so`.
