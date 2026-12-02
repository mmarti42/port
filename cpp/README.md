# Движок Ranger для Greenplum на C++

Библиотека C++17 вычисляет права в процессе вызывающего приложения. На вход поступает полный документ `ServicePolicies` с `serviceDef.name = "greenplum"` и массивом `policies`. Имя экземпляра `serviceName` задаёт администратор. Один экземпляр движка обслуживает несколько запросов к этому снимку. Вызывающее приложение отвечает за доставку согласованного снимка и применение результата к SQL.

## Проверка в Docker

Обе команды запускаются из корня репозитория. Первая собирает CLI с библиотекой, вторая сверяет решения C++ с движком Apache Ranger 2.9.0 из Java-образа проекта.

```sh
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

Политика № 101 версии 7 разрешает чтение и явно запрещает запись. CLI печатает по одному ответу на строку. На Linux с готовым файлом запросов используйте перенаправление стандартного ввода.

```sh
docker compose run --rm -T cpp-engine /data/testdata/greenplum/greenplum_access.json < requests.jsonl
```

## Вызов из C++

В проекте на CMake подключите каталог `cpp/` из полного checkout этой ветки и свяжите вызывающий модуль с целью `ranger_greenplum_engine`. Сборка для Linux использует компилятор C++17, CMake, Python 3, nlohmann/json ≥ 3.11, заголовки Boost.Multiprecision, ICU4C и CCTZ 2.5. Dockerfile собирает библиотеку и CLI, поставляет базу часовых поясов. Для собственной сборки можно указать распакованный исходный код CCTZ через `FETCHCONTENT_SOURCE_DIR_CCTZ`. [Рецепт сборки](Dockerfile) · [Зависимости и цели](CMakeLists.txt)

```cmake
add_subdirectory(vendor/port/cpp)
target_link_libraries(my_greenplum_module PRIVATE ranger_greenplum_engine)
```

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

## Имена пользователей и групп

Перед проверкой политик `RangerNameMapper` применяет настройку регистра, а затем цепочку правил Ranger RegEx. Например, эти поля снимка преобразуют `ALICE@CORP` в `alice`. Для групп используются ключи с `groupname` вместо `username`.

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

По умолчанию преобразование выключено. Для регистра доступны `root` (по умолчанию), `en`, `tr`, `az` и `lt`. Дополнительные правила задаются ключами `.regex.1`, `.regex.2` и далее до первого пропуска номера. Ranger применяет замену ко всем совпадениям, в том числе без суффикса `g`. Ошибка Java-синтаксиса останавливает цепочку с именем, полученным на предыдущем шаге. Для неподдержанного варианта сопоставления C++ возвращает ошибку, которую вызывающее приложение должно обработать до выдачи разрешения.

Движок использует библиотеку ICU и таблицы символов из эталонной JDK 17. Сравнение проверяет все кодовые единицы результата, включая непарные суррогаты. Имена с такими единицами передаются в JSON как `\uXXXX`. Проверку можно запустить командой `docker compose --profile verification run --rm --build -e RANGER_CPP_PARITY_SUITE=names cpp-parity`.

| Проверка | Совпало | Диагностика |
|---|---:|---:|
| Цепочки вызовов оригинального `RegEx.transform` | 24 | 0 |
| Преобразования регистра в четырёх локалях JDK | 28 056 | 0 |
| Основной корпус `patterns_generated.json.gz` | 315 056 | 0 |
| Дополнительный корпус графем | 8 625 | 124 |
| Дополнительный корпус обратных ссылок | 16 394 | 4 122 |

В двух дополнительных корпусах диагностика относится к составным границам графем и сочетаниям обратных ссылок с ветвлением, символами вне BMP и Unicode-преобразованиями регистра. Сравнения строк в таблице выполняются до выбора политики. Приёмка итогового решения `permit/deny` для нормализованного имени выполняется отдельно. [Корпуса и генераторы эталонных результатов](../testdata/apache/requestprocessor/README.md) · [Сравнение строк](tests/NameMappingParity.java) · [Сравнение политик для нормализованных имён](tests/IdentityParity.java)

## Снимок и результаты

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

Применимый JavaScript в политике приводит к явному DENY с причиной `JavaScript execution is disabled`. Для отказа по конкретной политике возвращаются её ID и версия. Для запрета по селектору сервиса идентификатор равен `-1`. При фильтрации аудита окончательный `isAudited` определяется также настройками Ranger. Доставку событий аудита выполняет приложение. [Примеры доступа и тегов](../testdata/greenplum/greenplum_tags.json) · [Примеры масок и фильтров](../testdata/greenplum/greenplum_transforms.json) · [Примеры зон](../testdata/greenplum/zones/greenplum_zones.json)

Таблица соответствий показывает путь от каждого рабочего этапа C++ до исходного класса Java и соответствующих тестов. Результаты реальных прогонов и известные границы совместимости приведены в статусе ветки. [Карта классов](CLASS-MAP.md) · [Статус проверки](../docs/status.md)
