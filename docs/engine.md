# Движок Ranger для Greenplum на C++

Библиотека C++17 вычисляет права в процессе вызывающего приложения. На вход поступает полный документ `ServicePolicies` с `serviceDef.name = "greenplum"` и массивом `policies`. Имя сервиса `serviceName` задаёт администратор. Вызывающее приложение отвечает за доставку согласованного снимка и применение результата к SQL.

На стенде Greenplum 6.27.1 воркер `sdp_authz` публикует в одном сегменте DSM скомпилированные правила и массив точных имён таблиц. SQL-бэкенд один раз подготавливает движок для текущего снимка политик и повторно использует его для проверок доступа. При каждой проверке движок вычисляет решение для переданного пользователя, ресурса и операции. Когда воркер публикует новое поколение, при следующей проверке бэкенд восстанавливает локальные объекты правил из нового снимка. Точные имена таблиц он читает непосредственно из DSM. [Метод `evaluateOrdered()`](../include/ranger/engine.hpp) · [Стенд с Ranger и DSM](../test/gp6/README.md)

## Тесты движка на Linux без Docker

[Инструкция в test/pdp](../test/pdp/README.md) описывает CTest, полную сверку с Java и проверку внешнего HTTP-сервиса.

## Обновление таблиц

Компилятор читает семь готовых файлов `.inc` из [src/data/tables](../src/data/tables/). Даже при чистой сборке `sdp_authz.so` CMake не запускает генераторы.

Оба генератора работают независимо друг от друга. Выполняйте команды из корня проекта. Для проверки используйте каталог `out/headers`, чтобы сохранить файлы в рабочей копии без изменений.

### Таблицы Unicode и часовых поясов

[generate_tables.py](../src/data/generate_tables.py) создаёт пять таблиц из [данных Unicode](../src/data/unicode/) и [списка смещений часовых поясов](../src/data/jdk17-raw-offsets.txt). Для проверки достаточно Python 3 и `cmp`.

```sh
python3 src/data/generate_tables.py out/headers && (
    for file in ranger_casefold.inc ranger_regex_properties.inc ranger_regex_names.inc \
                ranger_regex_canonical.inc ranger_zone_offsets.inc; do
        cmp "src/data/tables/$file" "out/headers/$file" || exit 1
    done
)
```

### Таблицы регистра

[GenerateJavaTables.java](../src/data/GenerateJavaTables.java) создаёт `ranger_lowercase.inc` и `ranger_namecase.inc` напрямую из JDK 17. Эталонная версия — Temurin 17.0.21+9. Первая строка содержит комментарий с именем генератора и версией JDK. В примере для Bash сравниваются данные начиная со второй строки.

```bash
java --add-exports java.base/jdk.internal.icu.lang=ALL-UNNAMED \
     --add-opens java.base/sun.text=ALL-UNNAMED \
     --add-opens java.base/java.lang=ALL-UNNAMED \
     src/data/GenerateJavaTables.java out/headers && (
    for file in ranger_lowercase.inc ranger_namecase.inc; do
        test -s "src/data/tables/$file" && test -s "out/headers/$file" || exit 1
        cmp <(tail -n +2 "src/data/tables/$file") <(tail -n +2 "out/headers/$file") || exit 1
    done
)
```

Чтобы обновить таблицы, укажите `src/data/tables` вместо `out/headers` в команде нужного генератора. Проверьте изменения через `git diff --stat -- src/data/tables`, запустите `./test/run-native.sh` и сохраните обновлённые таблицы вместе с изменениями исходных данных.

## Вызов из C++

Пример ниже показывает работу внутренних классов. SQL-расширение использует [публичную функцию C](../include/sdp_authz.h). Код C++ компилируется в объектные файлы и входит в `sdp_authz.so`.

Календарные условия и сроки действия проверяются через `icu::GregorianCalendar` и `icu::TimeZone`. Переменная `TZ` задаёт локальный часовой пояс процесса. Для воспроизведения результатов на другой машине задайте `ICU_TIMEZONE_FILES_DIR` до старта процесса. В скомпилированный снимок попадает идентификатор зоны, по которому бэкенд восстанавливает её правила. [Настройка и версия данных](../test/tzdb/README.md) · [Календарные преобразования](../src/ranger/time_zone.cpp)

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

Чтобы проверить пример, загрузите тестовый снимок в `snapshotText` и передайте каждый запрос в `requestText`. Для пользователя `alice` политика № 101 разрешает `select` и запрещает `insert` на таблице `analytics.public.orders`. [Снимок](../test/pdp/greenplum/greenplum_access.json) · [Запрос SELECT](../test/pdp/examples/access-select.json) · [Запрос INSERT](../test/pdp/examples/access-insert.json)

В примере `snapshotText` и `requestText` — строки с JSON. `parseJavaJson` сохраняет порядок имён при дублирующихся адресах почты, порядок ключей при подстановке токена и экранированные кодовые единицы UTF-16, которые принимает Gson. Для сериализации результата доступна `ranger::dumpJavaJson(result)`. Для уже разобранных документов есть перегрузки с `nlohmann::json` и `nlohmann::ordered_json`. Для установки новой версии приложение конструирует новый экземпляр и передаёт его следующим запросам после успешной загрузки. Читатели прежнего экземпляра продолжают работать со своим снимком.

`resource.elements` содержит компоненты имени объекта согласно `serviceDef`. Значением компонента может быть строка или массив строк. `resourceMatchingScope` задаёт область запроса, `resourceElementMatchingScopes` — область для отдельных компонентов. Для запроса можно передать `userGroups`, `userRoles`, `resource.ownerUser`, `context` и `accessTime`. Ответ содержит `isAllowed`, `isAccessDetermined`, `isAudited`, `policyId`, `policyVersion` и `zoneName`. Отсутствие разрешения означает отказ для вызывающего приложения. При включённом в конфигурации Ranger fallback значение `isAccessDetermined=false` позволяет вызывающему коду обратиться к собственному источнику прав.

Ошибка загрузки снимка или обработки запроса приходит в виде исключения C++. Вызывающая сторона должна обработать его до возврата в C-код и разрешать доступ только после успешного `evaluate`.

Передавайте фактическое имя пользователя в `user`, имя владельца в `resource.ownerUser`, а явный набор ролей — массивом в `userRoles`. При отсутствующем или равном `null` пользователе именное правило и правило для `{USER}` пропускаются. Групповое разрешение проверяется по группам запроса и настройкам UserStore. При подготовке запроса движок сам заполняет служебный контекст для подстановки имён в ресурсы. [Проверка субъектов](../test/pdp/java/GreenplumParity.java) · [Проверка токенов](../test/pdp/java/TokenParity.java)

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

По умолчанию преобразование выключено. Для регистра укажите язык JVM экземпляра Ranger, например `ru`, `de-DE` или `tr`. Значение по умолчанию — `root`. В турецкой, азербайджанской и литовской локалях действуют локальные правила регистра. Для выбора строчной формы греческой сигмы движок использует границы слов `ROOT` во всех локалях. Для `th` и её вариантов результат может отличаться от Java. [Ограничения порта](OMISSIONS.md)

Дополнительные правила задаются ключами `.regex.1`, `.regex.2` и далее до первого пропуска номера. Ranger применяет замену ко всем совпадениям, в том числе без суффикса `g`. Ошибка Java-синтаксиса останавливает цепочку с именем, полученным на предыдущем шаге. Для неподдержанного варианта сопоставления C++ возвращает ошибку, которую вызывающее приложение должно обработать до выдачи разрешения.

В регулярном выражении `\N{COMMERCIAL AT}` означает символ `@`. В JSON строка с этим выражением записывается как `"\\N{COMMERCIAL AT}"`. Таблица имён Unicode встраивается в библиотеку при сборке. [Исходные данные](../src/data/unicode/unicode17_names.json.gz) · [Обработка имени символа](../src/ranger/name_mapper.cpp)

Движок использует библиотеку ICU и таблицы символов из эталонной JDK 17. Сравнение проверяет все кодовые единицы результата, включая непарные суррогаты. Имена с такими единицами передаются в JSON как `\uXXXX`. Проверку можно запустить командой `RANGER_CPP_PARITY_SUITE=names sh test/pdp/verify.sh out/pdp`.

| Проверка | Совпало | Диагностика |
|---|---:|---:|
| Цепочки вызовов оригинального `RegEx.transform` | 24 | 0 |
| Преобразования регистра в четырёх локалях JDK | 28 056 | 0 |
| Регистр имён в 1 013 локалях JDK 17, за исключением вариантов `th` | 32 416 | 0 |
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
`RANGER_CPP_PARITY_SUITE=utf16 sh test/pdp/verify.sh out/pdp`.
Скрипт сравнивает имена после `RegEx.transform` с оригинальным Ranger 2.9.0,
проверяет 46 контрольных примеров на строках из скалярных значений Unicode
и 142 решения ACCESS для политик Greenplum, использующих преобразованные имена.
[Проверка строк](../test/pdp/java/Utf16PatternParity.java) · [Наборы политик](../test/pdp/greenplum/requestprocessor/)

Для lookbehind C++ воспроизводит поиск от ближайшей допустимой позиции, вычисление ширины в 32-битном `int` JDK и время жизни захваченных групп. Набор окон проверяет 61 выражение на 1 023 строках и 488 дополнительных замен. Набор переполнений проверяет 26 выражений на 532 строках и ещё 249 замен. Для каждой пары выражения и строки тест сверяет преобразованное имя с живым `RegEx.transform`. Закреплённая контрольная сумма также проверяет поведение эталонной JDK при поиске и замене. При превышении предела глубины нативного поиска вызывающее приложение получает диагностику. [Окна поиска](../test/pdp/apache/requestprocessor/lookbehind_windows.json) · [Переполнения](../test/pdp/apache/requestprocessor/lookbehind_overflow.json) · [Реализация lookbehind](../src/ranger/java_lookbehind_captures.cpp)

Для проверки влияния преобразованного имени на доступ тест передаёт одинаковые запросы C++ и Java PDP. Проверяются 15 решений из `lookbehind_access.json` и ещё 150 решений из примеров Greenplum для пользователей, групп и ролей. В примерах с пакетным запросом сравнивается доступ к каждой базе. [Проверка разрешений](../test/pdp/java/IdentityParity.java) · [Пример с именами пользователей и групп](../test/pdp/greenplum/requestprocessor/supplementary/README.md)

Составные границы графем проверяются командой `RANGER_CPP_PARITY_SUITE=graphemes sh test/pdp/verify.sh out/pdp`. Для каждой пары шаблона и строки тест получает окончательное имя из оригинального `RegEx.transform`. Эталон JDK дополнительно сверяет границы совпадений, захваченные группы и замены с закреплёнными контрольными суммами. Назначение права нормализованному имени проверяется в отдельных политиках Greenplum. [Корпуса и генераторы эталонных результатов](../test/pdp/apache/requestprocessor/README.md) · [Сравнение строк](../test/pdp/java/NameMappingParity.java) · [Сравнение политик для нормализованных имён](../test/pdp/java/IdentityParity.java)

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
`RANGER_CPP_PARITY_SUITE=zones sh test/pdp/verify.sh out/pdp`.
В выводе видны имена зон, которые выбрали независимо созданные Java PDP на одинаковых входных данных.

При обычной конфигурации Ranger использует trie для отбора кандидатов. При явном
`ranger.plugin.greenplum.policyengine.option.disable.trie.lookup.prefilter=true`
C++ дополнительно проверяет, соответствует ли назначенный тег ресурсу каждой рассматриваемой
теговой политики данного типа и зоны. Если в области запроса встретился кандидат с несовпадающим тегом,
`evaluate` и `getResourceACLs` завершаются с `std::invalid_argument` и сообщением
`tag policy applicability is ambiguous with trie lookup disabled`.
Вызывающее приложение должно завершить такую проверку отказом. На ресурсах без назначенных тегов и при полном
соответствии рассматриваемых тегов политикам запрос выполняется обычным порядком.

При том же отключении trie опция `ranger.plugin.greenplum.policyengine.option.cache.audit.results`
(по умолчанию `true`) включает кеш признака аудита для обычного режима аудита.
Ключом служит строка ресурса. ACCESS, DATAMASK и ROWFILTER одного зонального репозитория читают общий кеш.
Ёмкость задаёт `ranger.plugin.<serviceName>.policyengine.auditcachesize`, по умолчанию 65 536 записей.
С включённым trie Java и C++ вычисляют признак аудита при каждом запросе.

Если приложение уже имеет отдельные документы `ServicePolicies`, `RangerRoles`, `ServiceTags` и `RangerUserStore`, передайте их через `RangerPolicyEngine::fromSnapshots(RangerEngineInputs)`. Обязательное поле структуры — `servicePolicies`. Метод `fromOrderedJson` принимает объединённый документ с полями из таблицы.

| Данные | Как передать |
|---|---|
| Ресурсные политики, политики тегов и зон | Штатные поля `ServicePolicies.policies`, `tagPolicies`, `securityZones`, `serviceDef`, `serviceConfig`, `auditMode`. Для загрузки требуется полный снимок. |
| Назначения тегов объектам | Дополнительное поле `serviceTags` содержит полный документ Ranger `ServiceTags`. В нём находятся ресурсы, теги и связи между ними. |
| Членство и атрибуты | Поля `roles` для `RangerRoles` и `userStore` для `RangerUserStore`. Движок разрешает вложенные роли, учитывает группы и обрабатывает настройки преобразования имён. |
| Параметры плагина | Объект `pluginConfig` с полными именами свойств, например `ranger.plugin.greenplum.use.rangerGroups`. В снимке `serviceConfig` остаётся конфигурацией конкретной службы Ranger. |

| Операция | Что получает вызывающее приложение |
|---|---|
| `evaluate`, `policyType=0` или поле опущено | Решение ACCESS. Учитываются allow/deny, исключения, приоритеты, владелец, роли, подразумеваемые и составные права, теги, зоны, условия и сроки действия. |
| `evaluate`, `policyType=1` | Решение DATAMASK. При выборе маски `additionalInfo` содержит `maskType`, `maskCondition`, `maskedValue`. |
| `evaluate`, `policyType=2` | Решение ROWFILTER. При выборе фильтра `additionalInfo.filterExpr` содержит выражение для вызывающего приложения. |
| `getResourceACLs` | Записи ACL по пользователям, группам и ролям, включая условные результаты, маски и фильтры. |

В ответе ACCESS доступны `isAllowed`, `isAccessDetermined`, `isAudited`, `policyId`, `policyVersion` и `zoneName`. При наличии причины в `RangerAccessResult.getReason()` появляется поле `reason`: например, `superuser` при проверке статуса суперпользователя или `matched deny-all-else policy` при срабатывании правила `isDenyAllElse`. Для политики с отключённым JavaScript движок возвращает `reason` со значением `JavaScript execution is disabled`.

Для ACCESS поле `additionalInfo` отсутствует, пока соответствующее Java-значение равно `null`. При копировании решения для выбранного права или тега Ranger создаёт пустую карту, и в JSON появляется `"additionalInfo": {}`. Это различие проверяет сравнение полного решения. В ответах DATAMASK и ROWFILTER поле присутствует и может содержать `null`, если обязательство по политике не выбрано. [Вычисление результата](../src/ranger/engine.cpp) · [Сравнение с Java](../test/pdp/java/GreenplumParity.java)

Применимый JavaScript в политике приводит к явному DENY с причиной `JavaScript execution is disabled`. Для отказа по конкретной политике возвращаются её ID и версия. Для запрета по селектору сервиса идентификатор равен `-1`. При фильтрации аудита окончательный `isAudited` определяется также настройками Ranger. Результат содержит локальный признак аудита. Отправка событий исключена из `sdp_authz`. [Примеры доступа и тегов](../test/pdp/greenplum/greenplum_tags.json) · [Примеры масок и фильтров](../test/pdp/greenplum/greenplum_transforms.json) · [Примеры зон](../test/pdp/greenplum/zones/greenplum_zones.json)

Таблица соответствий показывает путь от каждого рабочего этапа C++ до исходного класса Java и соответствующих тестов. Результаты реальных прогонов и известные границы совместимости приведены в статусе ветки. [Карта классов](CLASS-MAP.md) · [Статус проверки](status.md)
