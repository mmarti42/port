# Проверка политик без Docker

Все команды выполняются из корня репозитория. Сборка тестов запускается отдельно от сборки `sdp_authz.so`. Выберите проверку по доступному окружению.

| Что есть на машине | Что запускать |
|---|---|
| Компилятор C++17 и зависимости движка | [CTest на сохранённых политиках](#локальные-тесты-движка) |
| Дополнительно JDK 17 и JAR Ranger 2.9.0 | [Сравнение с Java](#сравнение-с-java) |
| Доступный HTTP-сервис Ranger PDP с тестовыми данными | [Проверку REST API](#проверка-rest-api) |

## Локальные тесты движка

Нужны CMake ≥ 3.16, Make или Ninja, Python 3, компилятор C++17, nlohmann/json ≥ 3.11, заголовки Boost.Multiprecision и ICU для разработки. Для первой сборки нужен доступ к архиву CCTZ 2.5. Если исходники CCTZ уже распакованы, укажите их каталог через `-DFETCHCONTENT_SOURCE_DIR_CCTZ=/opt/cctz-2.5`. Для этого этапа достаточно локальных данных и зависимостей C++.

```sh
cmake -S test/pdp -B out/pdp -DCMAKE_BUILD_TYPE=Release
cmake --build out/pdp --parallel 2
(cd out/pdp && ctest --output-on-failure)
```

Ожидаются 19 успешных тестов. `pdp.embed` проверяет вызов C++ API. Девять наборов проверяются двумя способами.

- `pdp.json.*` загружают правила из JSON и сразу вычисляют решения.
- `pdp.compiled.*` берут тот же снимок, выполняют `freeze()` и сериализацию в CBOR, затем `thaw()` и проверку. Буфер и таблица имён находятся в оперативной памяти. Этот путь моделирует чтение нового поколения DSM. Реальную публикацию DSM проверяет [стенд GP6](../gp6/README.md).

Для одного набора выполните `(cd out/pdp && ctest -R greenplum_access --output-on-failure)`. В [greenplum_access.json](greenplum/greenplum_access.json) политика 101 версии 7 разрешает пользователю `alice` чтение `analytics.public.orders` и запрещает вставку.

## Сравнение с Java

Соберите тестовые программы по инструкции выше. Скрипт использует локальные JAR Apache Ranger и запускается без сервера PDP. Он сравнивает одни и те же политики, запросы и время с Java в обоих режимах загрузки. Нужны `java`, `javac`, `sha256sum` и Python 3. Для воспроизведения календарных и Unicode-проверок используйте OpenJDK 17.0.21+9 с tzdata 2026e.

Если установлено несколько JDK, выберите эталонный перед запуском. Подставьте его локальный путь и проверьте версию.

```sh
export JAVA_HOME=/opt/jdk-17.0.21+9
export PATH="$JAVA_HOME/bin:$PATH"
java -version
```

Для Java возьмите целиком каталог `ews/webapp/WEB-INF/lib` из дистрибутива Ranger Admin 2.9.0. Достаточно распакованного дистрибутива. Сам Ranger Admin и кластер Greenplum для сверки не требуются. Укажите путь к каталогу и подготовьте четыре тестовые библиотеки из Maven Central.

```sh
export RANGER_ADMIN_LIB=/opt/ranger/ranger-2.9.0-admin/ews/webapp/WEB-INF/lib
export RANGER_PARITY_LIB="$PWD/out/ranger-parity-lib"
mkdir -p "$RANGER_PARITY_LIB"
for artifact in \
    junit/junit/4.13.2/junit-4.13.2.jar \
    org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar \
    org/mozilla/rhino/1.9.1/rhino-1.9.1.jar \
    org/mozilla/rhino-engine/1.9.1/rhino-engine-1.9.1.jar
do
    curl -fsSL "https://repo.maven.apache.org/maven2/$artifact" -o "$RANGER_PARITY_LIB/${artifact##*/}" || exit 1
done
```

JAR-файлы можно принести на тестовую машину заранее. Скрипт проверяет SHA-256 этих четырёх JAR, двух исходных классов Apache, оригинальных тестовых данных и архива часовых поясов. Rhino входит в окружение Java-эталона. Для применимого JavaScript в C++ проверяется `DENY` с причиной `JavaScript execution is disabled`.

Сначала можно проверить только пользователей и группы. Затем выполните полный прогон.

```sh
RANGER_CPP_PARITY_SUITE=subjects sh test/pdp/verify.sh out/pdp
sh test/pdp/verify.sh out/pdp
```

При полном прогоне в каждом режиме совпадают 39 575 решений и 290 ACL. Ожидается `Mismatches: 0` и код выхода 0. Отдельно проверяются 260 отказов на JavaScript и 9 ACL со скриптами, а также календари, преобразования имён и работа API из нескольких потоков. Из сравнения регистра исключены локали с языком `th`. [Отличия от Apache Ranger](../../docs/OMISSIONS.md)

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
- [gp6](gp6/) — небольшой снимок для тестов DSM и контрольные события аудита. [examples](examples/) — отдельные запросы.
- [java](java/) и [reference](reference/) — компараторы и необходимые тестовые классы Java. [upstream](upstream/) содержит дополнительные исходные тесты Apache и архивные данные. Их полный исторический стенд сохранён в [ревизии 7bb4d11](https://github.com/mmarti42/port/tree/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30). Команды из старых отчётов о генерации относятся к прежним ревизиям.
- [src/test/pdp](../../src/test/pdp/) — тестовые программы C++. [src/ranger](../../src/ranger/) — тот же код обработки политик, который входит в `sdp_authz.so`.
