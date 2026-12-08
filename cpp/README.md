# Движок Ranger для Greenplum на C++

Библиотека C++17 вычисляет права в процессе вызывающего приложения. На вход поступает полный документ `ServicePolicies` с `serviceDef.name = "greenplum"` и массивом `policies`. Имя сервиса `serviceName` задаёт администратор. Вызывающее приложение отвечает за доставку согласованного снимка и применение результата к SQL.

На стенде Greenplum 6.27.1 воркер `sdp_authz` публикует в одном сегменте DSM скомпилированные правила и массив точных имён таблиц. SQL-бэкенд один раз подготавливает движок для текущего снимка политик и повторно использует его для проверок доступа. При каждой проверке движок вычисляет решение для переданного пользователя, ресурса и операции. Когда воркер публикует новое поколение, при следующей проверке бэкенд восстанавливает локальные объекты правил из нового снимка. Точные имена таблиц он читает непосредственно из DSM. [Метод `evaluateOrdered()`](include/ranger/engine.hpp) · [Стенд с Ranger и DSM](../greenplum/dsm-runtime/README.md)

В отдельном эксперименте SQL-бэкенд запрашивает решение у воркера через Unix-сокет. Там проверено, как исключение внутри воркера и его аварийный выход влияют на открытые SQL-соединения. [Тестовый bgworker C++](../greenplum/cpp-runtime/README.md)

## Тесты движка на Linux без Docker

Для сборки нужны компилятор C++17, CMake 3.16 или новее, Make или Ninja, Python 3, nlohmann/json ≥ 3.11, заголовки Boost.Multiprecision и ICU4C для разработки. Например, на Alpine 3.22 зависимости для сборки с Make устанавливаются командой `apk add g++ cmake make python3 nlohmann-json boost-dev icu-dev`.

Выполните команды из корня репозитория. При первой сборке CMake скачает исходники CCTZ 2.5. Для автономной сборки добавьте к первой команде `-DFETCHCONTENT_SOURCE_DIR_CCTZ=/путь/к/cctz-2.5`, указав распакованные исходники.

```sh
cmake -S cpp -B out/native -DRANGER_BUILD_NATIVE_TESTS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build out/native --parallel 2
(cd out/native && ctest --output-on-failure)
```

CTest подаёт одни и те же запросы движку, загруженному из JSON, и движку, восстановленному из скомпилированного снимка. Ожидания охватывают разрешения и отказы, условия, зоны, теги, маски, фильтры строк и причину отказа при совпадении политики с JavaScript. Тест `pdp.embed` проверяет параллельное чтение и независимость экземпляров с разными снимками. Для этих тестов достаточно файлов репозитория и зависимостей сборки. Часовые пояса распаковываются в каталог сборки. [Тестовые политики и запросы](../testdata/greenplum/) · [Тест API](tests/embed_smoke.cpp)

## Проверка в Docker

Для нового рабочего каталога клонируйте ветку с C++-движком. Первая команда Docker собирает CLI с библиотекой, вторая сверяет решения C++ с движком Apache Ranger 2.9.0 из Java-образа проекта.

```sh
git clone --branch feature/greenplum-cpp-engine git@github.com:mmarti42/port.git
cd port
docker compose build cpp-engine
docker compose --profile verification run --rm --build cpp-parity
```

Для ручной проверки подайте по одному JSON-запросу на строку. В PowerShell этот пример проверяет право `select`, а затем `insert` у пользователя `alice` на таблицу `analytics.public.orders`.

```powershell
@(
  '{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}'
  '{"user":"alice","accessType":"insert","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}'
) | docker compose run --rm -T cpp-engine /data/testdata/greenplum/greenplum_access.json
```

Политика № 101 версии 7 разрешает чтение и явно запрещает запись. CLI печатает по одному ответу на строку. На Linux можно запустить оба запроса прямо из репозитория.

```sh
cat docs/examples/access-select.json docs/examples/access-insert.json | docker compose run --rm -T cpp-engine /data/testdata/greenplum/greenplum_access.json
```

Для проверки собственной выгрузки на Linux поместите `ServicePolicies.json` в каталог `inputs` рядом с `compose.yaml`. Создайте `requests.jsonl` с именами объектов и прав из вашего определения сервиса. Команда монтирует каталог снимка только для чтения.

```sh
docker compose run --rm -T -v "$PWD/inputs:/snap:ro" cpp-engine /snap/ServicePolicies.json < requests.jsonl
```

## Вызов из C++

В проекте на CMake подключите каталог `cpp/` из полного checkout этой ветки и свяжите вызывающий модуль с целью `ranger_greenplum_engine`. Сборка для Linux использует компилятор C++17, CMake, Python 3, nlohmann/json ≥ 3.11, заголовки Boost.Multiprecision, ICU4C и CCTZ 2.5. Для встраивания в bgworker собирайте библиотеку в окружении с ABI целевого Greenplum. Dockerfile собирает библиотеку и standalone CLI на Alpine и поставляет базу часовых поясов. Для собственной сборки можно указать распакованный исходный код CCTZ через `FETCHCONTENT_SOURCE_DIR_CCTZ`. [Рецепт сборки](Dockerfile) · [Зависимости и цели](CMakeLists.txt)

```cmake
add_subdirectory(vendor/port/cpp)
target_link_libraries(my_greenplum_module PRIVATE ranger_greenplum_engine)
```

Для воспроизведения календарных решений на другом Linux-хосте распакуйте `internal/tzdb/zoneinfo.zip` в отдельный каталог. Перед запуском процесса задайте `TZDIR` с путём к этому каталогу и `TZ` с часовым поясом эталонного Java PDP, например `UTC`. В Docker-образе закреплённые файлы уже находятся в `/usr/share/zoneinfo`. [Версия данных и контрольная сумма](../internal/tzdb/README.md) · [Чтение TZDIR в CCTZ 2.5](https://github.com/google/cctz/blob/v2.5/src/time_zone_info.cc#L393-L415)

```cpp
#include "ranger/engine.hpp"
#include "ranger/java_json.hpp"

auto snapshot = ranger::parseJavaJson(snapshotText);
auto engine = ranger::RangerPolicyEngine::fromOrderedJson(snapshot);
auto request = ranger::parseJavaJson(requestText);
auto result = engine.evaluateOrdered(request);
bool permit = result.at("isAllowed").get<bool>();
auto acl = engine.getResourceACLsOrdered(request);
```

В примере `snapshotText` и `requestText` — строки с JSON. `parseJavaJson` сохраняет порядок имён при дублирующихся адресах почты, порядок ключей при подстановке токена и экранированные кодовые единицы UTF-16, которые принимает Gson. Для сериализации результата доступна `ranger::dumpJavaJson(result)`. Для уже разобранных документов есть перегрузки с `nlohmann::json` и `nlohmann::ordered_json`. Для установки новой версии приложение конструирует новый экземпляр и передаёт его следующим запросам после успешной загрузки. Читатели прежнего экземпляра продолжают работать со своим снимком.

`resource.elements` содержит компоненты имени объекта согласно `serviceDef`. Значением компонента может быть строка или массив строк. `resourceMatchingScope` задаёт область запроса, `resourceElementMatchingScopes` — область для отдельных компонентов. Для запроса можно передать `userGroups`, `userRoles`, `resource.ownerUser`, `context` и `accessTime`. Ответ содержит `isAllowed`, `isAccessDetermined`, `isAudited`, `policyId`, `policyVersion` и `zoneName`. Отсутствие разрешения означает отказ для вызывающего приложения. При включённом в конфигурации Ranger fallback значение `isAccessDetermined=false` позволяет вызывающему коду обратиться к собственному источнику прав.

Ошибка загрузки снимка или обработки запроса приходит в виде исключения C++. Вызывающая сторона должна обработать его до возврата в C-код и разрешать доступ только после успешного `evaluate`. CLI завершает работу с кодом 2 при ошибке открытия или подготовки снимка. Ошибка отдельного запроса возвращает JSON с полем `error`, последующие строки продолжают обрабатываться, итоговый код равен 1.

Передавайте фактическое имя пользователя в `user`, имя владельца в `resource.ownerUser`, а явный набор ролей — массивом в `userRoles`. При отсутствующем или равном `null` пользователе именное правило и правило для `{USER}` пропускаются. Групповое разрешение проверяется по группам запроса и настройкам UserStore. При подготовке запроса движок сам заполняет служебный контекст для подстановки имён в ресурсы. [Проверка субъектов](tests/GreenplumParity.java) · [Проверка токенов](tests/TokenParity.java)

## Имена пользователей и групп

Перед проверкой политик `RangerNameMapper` применяет настройку регистра, а затем цепочку правил Ranger RegEx. Для компиляции регулярных выражений и замены подстрок используется ICU4C. Бинарный модуль требует ABI той версии ICU, с которой его собрали. Например, эти поля снимка преобразуют `ALICE@CORP` в `alice`. Для групп используются ключи с `groupname` вместо `username`.

```json
{
  "pluginConfig": {
    "ranger.plugin.greenplum.supports.name.transformation": true,
    "ranger.cpp.name.case.locale": "en"
  },
  "serviceConfig": {
    "ranger.plugins.conf.ldap.username.caseconversion": "lower",
    "ranger.plugins.conf.mapping.username.handler": "org.apache.ranger.ugsyncutil.transform.RegEx",
    "ranger.plugins.conf.mapping.regex.separator": "#",
    "ranger.plugins.conf.mapping.username.regex": "s#^([^@]+)@corp$#$1#"
  }
}
```

По умолчанию преобразование выключено. Для регистра укажите язык JVM экземпляра Ranger, например `ru`, `de-DE` или `tr`. Значение по умолчанию — `root`. В турецкой, азербайджанской и литовской локалях действуют локальные правила регистра. Для тайской воспроизведены границы слов и словарь JDK, от которых зависит строчная форма греческой сигмы в смешанных именах. Дополнительные правила задаются ключами `.regex.1`, `.regex.2` и далее до первого пропуска номера. Ranger применяет замену ко всем совпадениям, в том числе без суффикса `g`. Ошибка Java-синтаксиса останавливает цепочку с именем, полученным на предыдущем шаге. Для неподдержанного варианта сопоставления C++ возвращает ошибку, которую вызывающее приложение должно обработать до выдачи разрешения.

Движок использует библиотеку ICU и таблицы символов из эталонной JDK 17. Сравнение проверяет все кодовые единицы результата, включая непарные суррогаты. Имена с такими единицами передаются в JSON как `\uXXXX`. Проверку можно запустить командой `docker compose --profile verification run --rm --build -e RANGER_CPP_PARITY_SUITE=names cpp-parity`.

| Проверка | Совпало | Диагностика |
|---|---:|---:|
| Цепочки вызовов оригинального `RegEx.transform` | 24 | 0 |
| Преобразования регистра в четырёх локалях JDK | 28 056 | 0 |
| Все 1 017 локалей JDK, включая тайские словарные границы | 47 808 | 0 |
| Основной корпус `patterns_generated.json.gz` | 315 056 | 0 |
| Дополнительный корпус графем | 8 749 | 0 |
| Десять корпусов графем с группами, повторами, lookbehind и состоянием предыдущего совпадения | 1 525 474 | 0 |
| Поиск с заданной позиции и последовательные вызовы `find` в двух TSV-корпусах циклов | 1 868 | 0 |
| Дополнительный корпус обратных ссылок | 20 516 | 0 |
| Пустые совпадения и границы слов | 7 714 | 0 |
| Границы слов с составными шаблонами и непарными кодовыми единицами | 14 240 | 0 |
| Классы символов с канонической эквивалентностью | 4 872 | 0 |
| Поиск с суррогатами и цепочки замен в UTF-16 | 8 320 + 3 120 | 0 |
| Положительные и отрицательные lookbehind из закреплённого корпуса | 24 624 | 0 |
| Захваты внутри lookbehind, ветвления и чтение захвата из другой ветви | 15 360 | 0 |
| Окна поиска JDK с дополнительными символами Unicode и непарными суррогатами | 62 891 | 0 |
| Переполнение ширины lookbehind и чтение незаполненных групп | 14 081 | 0 |
| Составные шаблоны, канонические группы и символы вне BMP (`compound_utf16`, `canonical_units`, `supplementary_utf16`) | 69 102 | 0 |
| Lookbehind в составе этих корпусов | 15 610 | 0 |

Для отдельной проверки составных UTF-16 выражений выполните
`docker compose --profile verification run --rm --build -e RANGER_CPP_PARITY_SUITE=utf16 cpp-parity`.
Контейнер сравнивает имена после `RegEx.transform` с оригинальным Ranger 2.9.0,
проверяет 46 контрольных примеров на строках из скалярных значений Unicode
и 142 решения ACCESS для политик Greenplum, использующих преобразованные имена.
[Проверка строк](tests/Utf16PatternParity.java) · [Наборы политик](../testdata/greenplum/requestprocessor/)

Для lookbehind C++ воспроизводит поиск от ближайшей допустимой позиции, вычисление ширины в 32-битном `int` JDK и время жизни захваченных групп. Набор окон проверяет 61 выражение на 1 023 строках и 488 дополнительных замен. Набор переполнений проверяет 26 выражений на 532 строках и ещё 249 замен. Для каждой пары выражения и строки тест сверяет преобразованное имя с живым `RegEx.transform`. Закреплённая контрольная сумма также проверяет поведение эталонной JDK при поиске и замене. При превышении предела глубины нативного поиска вызывающее приложение получает диагностику. [Окна поиска](../testdata/apache/requestprocessor/lookbehind_windows.json) · [Переполнения](../testdata/apache/requestprocessor/lookbehind_overflow.json) · [Реализация lookbehind](src/java_lookbehind_captures.cpp)

Для проверки влияния преобразованного имени на доступ тест передаёт одинаковые запросы C++ и Java PDP. Проверяются 15 решений из `lookbehind_access.json` и ещё 150 решений из примеров Greenplum для пользователей, групп и ролей. В примерах с пакетным запросом сравнивается доступ к каждой базе. [Проверка разрешений](tests/IdentityParity.java) · [Пример с именами пользователей и групп](../testdata/greenplum/requestprocessor/supplementary/README.md)

Составные границы графем проверяются командой `docker compose --profile verification run --rm --build -e RANGER_CPP_PARITY_SUITE=graphemes cpp-parity`. Для каждой пары шаблона и строки тест получает окончательное имя из оригинального `RegEx.transform`. Эталон JDK дополнительно сверяет границы совпадений, захваченные группы и замены с закреплёнными контрольными суммами. Назначение права нормализованному имени проверяется в отдельных политиках Greenplum. [Корпуса и генераторы эталонных результатов](../testdata/apache/requestprocessor/README.md) · [Сравнение строк](tests/NameMappingParity.java) · [Сравнение политик для нормализованных имён](tests/IdentityParity.java)

## Снимок и результаты

Условие политики должно быть объявлено в `serviceDef.policyConditions` или поддерживаться как
неявное условие сервиса. При неизвестном имени конструктор C++ отклоняет снимок с диагностикой
`undeclared policy condition`, в том числе при `disable.custom.conditions=true`.
Java PDP 2.9.0 при включённых условиях журналирует неизвестное имя и пропускает условие.

При запросе `_any` к непустому ресурсу в нескольких пересекающихся зонах Ranger выбирает
первую зону, давшую разрешение. Если хеши имён зон попали в одну корзину Java `HashSet`,
порядок может зависеть от экземпляров объектов внутри JVM. На одном снимке с тремя такими зонами
независимые экземпляры Java PDP возвращали разные пары `zoneName` и `policyId` на один запрос.
C++ выбирает зону детерминированно. Идентификатор, версия, маска и фильтр в каждом ответе
принадлежат выбранной политике. Для такого перекрытия конкретная зона может отличаться
от отдельного запуска Java. Проверка сравнивает целые ответы трёх типов с ответами одного Java PDP.
Для пустого ресурса с `_any` и для конкретного права в пересекающихся зонах результат проверяется напрямую.

Эксперимент с 3, 10, 12 и 24 пересекающимися зонами запускается командой
`docker compose --profile verification run --rm --build -e RANGER_CPP_PARITY_SUITE=zones cpp-parity`.
В выводе видны имена зон, которые выбрали независимо созданные Java PDP на одинаковых входных данных.

При обычной конфигурации Ranger использует trie для отбора кандидатов. При явном
`ranger.plugin.greenplum.policyengine.option.disable.trie.lookup.prefilter=true`
C++ дополнительно проверяет, соответствует ли назначенный тег ресурсу каждой рассматриваемой
теговой политики данного типа и зоны. Если в области запроса встретился кандидат с несовпадающим тегом,
`evaluate` и `getResourceACLs` завершаются с `std::invalid_argument` и сообщением
`tag policy applicability is ambiguous with trie lookup disabled`. CLI записывает ту же ошибку в JSON.
Вызывающее приложение должно завершить такую проверку отказом. На ресурсах без назначенных тегов и при полном
соответствии рассматриваемых тегов политикам запрос выполняется обычным порядком.

При том же отключении trie опция `ranger.plugin.greenplum.policyengine.option.cache.audit.results`
(по умолчанию `true`) включает кеш признака аудита для обычного режима аудита.
Ключом служит строка ресурса. ACCESS, DATAMASK и ROWFILTER одного зонального репозитория читают общий кеш.
Ёмкость задаёт `ranger.plugin.<serviceName>.policyengine.auditcachesize`, по умолчанию 65 536 записей.
С включённым trie Java и C++ вычисляют признак аудита при каждом запросе.

Если приложение уже имеет отдельные документы `ServicePolicies`, `RangerRoles`, `ServiceTags` и `RangerUserStore`, передайте их через `RangerPolicyEngine::fromSnapshots(RangerEngineInputs)`. Обязательное поле структуры — `servicePolicies`. CLI использует представление тех же данных в одном JSON-файле.

| Данные | Как передать |
|---|---|
| Ресурсные политики, политики тегов и зон | Штатные поля `ServicePolicies.policies`, `tagPolicies`, `securityZones`, `serviceDef`, `serviceConfig`, `auditMode`. Для загрузки требуется полный снимок. |
| Назначения тегов объектам | Дополнительное поле `serviceTags` содержит полный документ Ranger `ServiceTags`. В нём находятся ресурсы, теги и связи между ними. |
| Членство и атрибуты | Поля `roles` для `RangerRoles` и `userStore` для `RangerUserStore`. Движок разрешает вложенные роли, учитывает группы и обрабатывает настройки преобразования имён. |
| Параметры плагина | Объект `pluginConfig` с полными именами свойств, например `ranger.plugin.greenplum.use.rangerGroups`. В снимке `serviceConfig` остаётся конфигурацией конкретной службы Ranger. |
| Набор геолокации | Если `serviceDef.contextEnrichers` включает штатный провайдер геолокации, `geoData` сопоставляет значению `FilePath` текст таблицы CSV. Две таблицы из Ranger входят в сборку. |

| Операция | Что получает вызывающее приложение |
|---|---|
| `evaluate`, `policyType=0` или поле опущено | Решение ACCESS. Учитываются allow/deny, исключения, приоритеты, владелец, роли, подразумеваемые и составные права, теги, зоны, условия и сроки действия. |
| `evaluate`, `policyType=1` | Решение DATAMASK. При выборе маски `additionalInfo` содержит `maskType`, `maskCondition`, `maskedValue`. |
| `evaluate`, `policyType=2` | Решение ROWFILTER. При выборе фильтра `additionalInfo.filterExpr` содержит выражение для вызывающего приложения. |
| `getResourceACLs` или CLI с аргументом `--acl` после пути к снимку | Записи ACL по пользователям, группам и ролям, включая условные результаты, маски и фильтры. |

В ответе ACCESS доступны `isAllowed`, `isAccessDetermined`, `isAudited`, `policyId`, `policyVersion` и `zoneName`. При наличии причины в `RangerAccessResult.getReason()` появляется поле `reason`: например, `superuser` при проверке статуса суперпользователя или `matched deny-all-else policy` при срабатывании правила `isDenyAllElse`. Для политики с отключённым JavaScript движок возвращает `reason` со значением `JavaScript execution is disabled`.

Для ACCESS поле `additionalInfo` отсутствует, пока соответствующее Java-значение равно `null`. При копировании решения для выбранного права или тега Ranger создаёт пустую карту, и в JSON появляется `"additionalInfo": {}`. Это различие проверяет сравнение полного решения. В ответах DATAMASK и ROWFILTER поле присутствует и может содержать `null`, если обязательство по политике не выбрано. [Вычисление результата](src/engine.cpp) · [Сравнение с Java](tests/GreenplumParity.java)

Применимый JavaScript в политике приводит к явному DENY с причиной `JavaScript execution is disabled`. Для отказа по конкретной политике возвращаются её ID и версия. Для запрета по селектору сервиса идентификатор равен `-1`. При фильтрации аудита окончательный `isAudited` определяется также настройками Ranger. Доставку событий аудита выполняет приложение. [Примеры доступа и тегов](../testdata/greenplum/greenplum_tags.json) · [Примеры масок и фильтров](../testdata/greenplum/greenplum_transforms.json) · [Примеры зон](../testdata/greenplum/zones/greenplum_zones.json)

Таблица соответствий показывает путь от каждого рабочего этапа C++ до исходного класса Java и соответствующих тестов. Результаты реальных прогонов и известные границы совместимости приведены в статусе ветки. [Карта классов](CLASS-MAP.md) · [Статус проверки](../docs/status.md)
