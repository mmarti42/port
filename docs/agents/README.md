# Карта для агента

Для C++-порта Greenplum начните с карты Java ↔ C++ ↔ Go. В ней указаны классы Ranger, файлы и функции обеих реализаций. Сверяйте решения на одном готовом снимке командой `docker compose --profile verification run --rm --build cpp-parity`. [Карта классов](../../cpp/CLASS-MAP.md) · [Интерфейс C++](../../cpp/include/ranger/engine.hpp) · [Наборы проверок](verification.md)

Для локального определения Greenplum используйте [serviceDef-корпус](service-definition.md). Он переиспользует ObjectRightsHttpCorpus, фиксирует матрицу прав и проверяет оба HTTP-движка после установки и restore.

Для запроса в области политики с любым JavaScript Go PDP обязан вернуть `DENY` с причиной `JavaScript execution is disabled`. Тег `js-execution-baseline` хранит последнюю исполняющую реализацию и результаты предыдущих прогонов с Rhino. [Контракт](../users/policies.md#javascript-в-политиках-greenplum) · [Исторический срез](javascript-baseline.md)

Для декларативных политик проверяйте наблюдаемый результат по Apache Ranger на одинаковых входах, включая обновление и восстановление. [Матрица Greenplum](../GREENPLUM-6-COVERAGE.md)

Текущий срез, подтверждённые проверки и открытые границы перечислены в [status.md](../status.md). Подробная таблица Java-класс ↔ Go-пакет уже находится в [корневой справке](../../README.md#навигация-по-исходным-классам). Здесь приведены маршруты работы.

## Публичный запрос даёт другой результат

Начать с [HTTP handler](../../internal/pdprest/handler.go), [JSON/MIME binding](../../internal/pdprest/protocol.go) и [контракта embedded](../../internal/authz/api.go). Далее проследить [подготовку View](../../internal/policystore/store.go), [выбор зоны](../../internal/policystore/zones.go), [движок ACCESS](../../internal/policyengine/engine.go) и [оценщик политики](../../internal/policyevaluator/evaluator.go).

Java-границу до оценки задают неизменённые [RangerPdpREST](../../oracle/pdp/src/RangerPdpREST.java), [RangerEmbeddedAuthorizer](../../oracle/embedded/RangerEmbeddedAuthorizer.java) и [RangerAuthzPlugin](../../oracle/embedded/RangerAuthzPlugin.java). Они показывают, какие нативные поля и проверки действительно создаёт публичный API.

Разделяйте отказ фильтра аутентификации, отказ делегирования, ошибку binding, ошибку валидации и нормальное решение DENY. Не изменяйте движок, чтобы исправить лишь HTTP-маршрут.

## Политика, определение сервиса или настройка

[Модели](../../internal/model/model.go) задают используемые типы. [snapshot](../../internal/snapshot/snapshot.go) сохраняет формат и метаданные выгрузки. [Store](../../internal/policystore/store.go) валидирует и публикует поколение. [ServiceSchema](../../internal/policyevaluator/resources.go) компилирует иерархию и права.

Названия ресурсов и прав приходят в `serviceDef` как данные. Новая допустимая иерархия, например ресурс функции и право `execute`, не должна требовать добавления специального SQL-имени в Go. Не объявляйте ветку недостижимой из-за отсутствия примера на стенде.

При параметре Java выяснить точное место чтения, значение по умолчанию и путь через `RangerAuthzConfig.getServiceProperties`. Поле `ServicePolicies.serviceConfig` и локальная plugin configuration — разные источники. Сквозной перенос показан в [custom conditions](../../internal/policystore/custom_conditions_test.go) и [исходном конфиге embedded](../../oracle/embedded/RangerAuthzConfig.java).

## Обновление меняет не те данные

Проследить цепочку [Admin client](../../internal/adminclient/client.go) → [refresher](../../internal/refresher/refresher.go) → [дельта](../../internal/snapshot/delta.go) → [InstallUpdate/View](../../internal/policystore/store.go) → [кеш](../../internal/policystore/cache.go).

Скачивание идёт вне публикации. `View` фиксирует одну generation. Новый набор заменяет её атомарно. HTTP 304 не означает пустой документ. Проверяйте поведение полного снимка, дельты, обновления только ролей/тегов/user store и восстановления из кеша отдельно.

В Ranger evaluator хранит регистр прав после ленивой инициализации и summary ACL при раскрытии ролей. Полная пересборка при любом refresh может быть неверна. См. [состояние оценщиков](../../internal/policystore/evaluator_state_test.go), [роли и ACL](../../internal/policystore/acl.go) и [сравнительные стадии](../../testdata/greenplum/acl/role-resolution-checks.json).

## Контекст и внешние данные

[Request processor](../../internal/requestprocessor/processor.go) обрабатывает имя/email, группы, IP, поля кластера и enrichers. Теги подбирает [tagenricher](../../internal/tagenricher/enricher.go). Источники пользователей планируются в [usersources](../../internal/policystore/usersources.go) и читаются [userstoreretriever](../../internal/userstoreretriever/retriever.go). [Геолокация](../../internal/geolocation/geolocation.go) использует локальные диапазоны.

Получение данных относится к refresh/инициализации. Оценка работает с принятыми снимками. Сохраняйте происхождение Admin, локального materialized и multi-source документов, порядок обработчиков и последнее реально обновившееся значение. Для отсутствующего документа сохраняйте настоящий Java null при передаче контекста в Go.

## Маски, фильтры, скрипты и ACL

[Transform engine](../../internal/transformpolicy/engine.go) выбирает DATAMASK/ROWFILTER. [Проверка скриптов](../../internal/policyevaluator/eval_gate.go) определяет политики, в области которых требуется мотивированный отказ. Сравните статические SQL-выражения и выражения с `${{…}}`. При добавлении пути авторизации проверьте, что обработка скриптовой политики заканчивается решением до вычисления скрипта.

Сверяйте тип и содержимое результата, условие маски, значение, фильтр, ID/версию и взаимодействие с ACCESS. Возвращённое выражение не означает исполненное преобразование SQL.

[Resource ACL repository](../../internal/resourceacl/repository.go) и [публичные permissions](../../internal/authz/permissions.go) описывают другую операцию, чем authorize. Сырые условия записей могут оставаться conditional при выключенном исполнении условий. Роль может раскрыться один раз при первом чтении summary.

## Где искать upstream

[Реестр](../RANGER-2.9.0-INVENTORY.tsv) содержит путь, роль файла, commit и SHA-256. Искать сначала через `rg`, затем читать Java-метод, вызывающие методы, конфигурацию и исходный тест. Закреплённый [Apache tree](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e) является внешней точкой входа.

Перенос пути до проверяемого результата и правила записи доказательств — в [verification.md](verification.md). Продолжение работы с документацией — в [maintenance.md](maintenance.md).

## Дополнения среза 3df4178

Следующие записи документируют исследования до `js-execution-baseline` включительно. Описанные результаты исполнения скриптов можно воспроизвести на этом теге.

| Область | Где повторять и что подтверждено |
|---|---|
| Typed hierarchy и восстановление кеша | [TypedDefinitionOracle](../../oracle/deltas/TypedDefinitionOracle.java), [Go-регрессия](../../internal/authz/typed_definition_test.go) и [стадии](../../testdata/greenplum/evaluator-state/typed-definition-checks.json). 60 запросов проверяют отсутствие typed hierarchy после дельты и restart, retained policies, зоны и теги. ACCESS и permissions сохраняют свою семантику |
| Отключение обработчиков | [ProviderSwitchOracle](../../oracle/deltas/ProviderSwitchOracle.java) и [Go-регрессия](../../internal/policystore/provider_switch_test.go). 24 сочетания тегов, пользовательских атрибутов и геолокации проверяют общий флаг и `enricherOptions.IsEnabled` в ресурсном и теговом определениях |
| Пустые совпадения Java Pattern | [EmptyAssertionOracle](../../oracle/requestprocessor/EmptyAssertionOracle.java) и [корпус](../../testdata/apache/requestprocessor/empty_assertions.json.gz). 7 714 наборов позиций UTF-16, whole match, find и replacement. Все позиции совпали, 6 028 результатов представимы в Go, 1 686 вставок создают одиночный суррогат и дают явную диагностику. Восемь запросов Greenplum проверяют итоговое имя и политику |

Эти независимые наборы дополняют доказательства из [status.md](../status.md). Они учитываются со своим входом и стадиями.

## Прямой eval, загрузчики и каноническая эквивалентность

- Прямой `eval` проходит AST-checker и исполняется закреплённым Goja. Исходная проверка литералов записана в [протоколе дерева 83e522a](../verification-83e522a.json). Актуальное runtime-поведение описано ниже. [Происхождение Goja](../../internal/thirdparty/goja/PROVENANCE.md) и [публичная регрессия](../../internal/policystore/script_eval_test.go)
- Канонические классы `(?c)` используют закреплённые данные JDK 17. [Отдельный корпус](../../testdata/apache/requestprocessor/canonical_cases.json.gz) проверяет 170 177 полных совпадений и 4 872 поисковых случая, включая исходное написание и UTF-16. Актуальные счётчики основного корпуса и границы находятся в [его описании](../../testdata/apache/requestprocessor/README.md).
- Выбор между стартом с очередной единицы UTF-16 и с очередной кодовой точки проверяют `CompoundUTF16Oracle.canonicalAtoms` и `TestCanonicalAtomsOnUnpairedInput`. `TestCanonicalUTF16PrincipalHTTP` сверяет 64 полных HTTP-ответа Ranger для двух профилей при загрузке и восстановлении кеша. [Политики и роли](../../testdata/greenplum/requestprocessor/canonical_units)
- Путь `\X` при поиске проверяют `TestGraphemeOffsetsAndRangerResults` и `TestGraphemeAtomsOnUnpairedInput`. Для публичного решения `TestGraphemeUTF16PrincipalHTTP` сравнивает с исходным `EmbeddedHttpOracle` 24 полных ответа при двух способах загрузки. Включение `GP6_STRICT_ACCEPTANCE=1` по-прежнему выявляет 26 строк с неподдержанной составной границей `\b{g}`. `CompoundUTF16Oracle.graphemeLookbehind` и `TestGraphemeLookbehindUTF16` проверяют ширину и группы в ретроспективном условии, а `TestGraphemeLookbehindPrincipalHTTP` сверяет 44 решения исходного Ranger и Go.
- Переключатели retriever сохраняют сами enrichers и явные данные. [TagRetrieverSwitchOracle](../../oracle/deltas/TagRetrieverSwitchOracle.java) и [UserRetrieverSwitchOracle](../../oracle/deltas/UserRetrieverSwitchOracle.java) проверяют штатную конфигурацию Java. [Go для тегов](../../internal/policystore/tag_retriever_switch_test.go) и [Go для пользователей](../../internal/refresher/user_retriever_switch_test.go) дополнительно проверяют refresh/cache и происхождение документов.

## Пустые роли и lookbehind

[RoleBootstrapOracle](../../oracle/deltas/RoleBootstrapOracle.java) использует настоящий `EmbeddedResourcePolicySource` и публичные authorize/permissions. Шесть форм `_roles` проверяются в двух режимах раскрытия ACL. Пропуск, `null`, `{}` и пустой список не дают членства. Прямая запись `alice` продолжает работать. [Go-регрессия](../../internal/policystore/role_bootstrap_test.go) использует те же политики и дополнительно проверяет null-update и восстановление кеша. Первый HTTP 304 с `lastKnownRoleVersion=-1` и последующий опрос после версии 4 проверяет [refresher](../../internal/refresher/initial_roles_test.go). Эти проверки отдельно описывают embedded-источник и настоящий Go HTTP-клиент.

Во всех 24 624 наблюдениях lookbehind совпали смещения, группы и преобразованное имя. Сюда входят 6 080 случаев с ошибочным шаблоном JDK и 72 результата с непарной единицей UTF-16. Для переполнения ширины проверены ещё 13 832 наблюдения, 249 отдельных входов и 60 полных HTTP-ответов при установке и после восстановления кеша. Три допустимых JDK-шаблона за пределами доказанного упрощения проверяются отдельно как ожидаемые диагностики Go. [Общий корпус](../../testdata/apache/requestprocessor/lookbehind_cases.json.gz) · [Дополнительные примеры](../../testdata/apache/requestprocessor/lookbehind_overflow.json) · [Проверка результатов](../../internal/requestprocessor/java_lookbehind_test.go)

## Выполнение строки JavaScript из запроса

Прямой runtime `eval` компилирует проверенный AST в текущей лексической области Goja. Контекст, locals и JSON bindings принадлежат внешнему скрипту. Входной текст не проходит повторную макроподстановку. [Общий fixture](../../testdata/greenplum/requestscripts/runtime-eval.json) содержит 55 входов с 39 совпавшими ответами, 3 install- и 13 runtime-диагностиками. [Lifecycle](../../testdata/greenplum/requestscripts/runtime-lifecycle.json) содержит 25 наблюдений с 21 совпадением и 4 диагностиками. Предыдущие [62 входа](../../testdata/greenplum/requestscripts/direct-eval.json) теперь дают 44 совпадения, 16 install- и 2 runtime-диагностики.

[DirectEvalOracle](../../oracle/condition/DirectEvalOracle.java) и [RuntimeEvalLifecycle](../../oracle/deltas/RuntimeEvalLifecycle.java) проверяют настоящий Java-authorizer. [Go lifecycle](../../internal/policystore/runtime_generation_test.go) проверяет обновление политики, ролей, кеш и закреплённый View. Остались явные границы объектов, типов внешних переменных, верхнеуровневых объявлений и повторного runtime `eval`. Пойманное исключение раскрывает только `.name`, явно созданный `Error` допускает прямое чтение `.name` и `.message`. Поддержка доступных Ranger-привязок не открывает произвольные Java-классы.

## UTF-16 в идентификаторе и преобразовании имени

HTTP-поле `requestId` проверяет [общий fixture](../../testdata/apache/pdp/http-request-ids.json) из 66 настоящих Java/Go ответов. В 36 ответах сравниваются точные единицы UTF-16. JSON-токен идентификатора совпал побайтово в 20 из этих 36 ответов. Отличия escape-записи в остальных сохраняют то же значение. Это отдельная характеристика сериализации. [Обработчик](../../internal/pdprest/request_id.go) сохраняет только верхний идентификатор успешного authorize/Multi. [Регрессия](../../internal/pdprest/request_id_test.go) включает binding, дубликаты, ошибки и отсутствие вложенного эха.

В [SurrogateOracle](../../oracle/requestprocessor/SurrogateOracle.java) сравниваются исходные единицы всех 8 320 результатов шаблонов и 3 120 цепочек правил. Из них 872 и 212 соответственно содержат непарный суррогат. Основной корпус Ranger RegEx совпал по всем 315 056 векторам, включая 25 со значением, содержащим непарную единицу. На имени с уже имеющимся непарным суррогатом следующему выражению требуется поддержка обработки отдельных единиц UTF-16. Для неподдержанного составного выражения возвращается ошибка совместимости. [Регрессия](../../internal/requestprocessor/java_surrogate_test.go) · [Описание корпусов](../../testdata/apache/requestprocessor/README.md)

### Имена в политике и в VM

Пакет `internal/jtext` хранит обычные символы как UTF-8, одиночную кодовую единицу как WTF-8 и выводит её в JSON через Unicode escape. Для сопоставления проверяются пользователь, группа и роль, членство по email и UserStore, ресурс с `{USER}`, владелец и ключи субъекта в ACL. Сравнивайте статус и полное тело ответа Java с обоими состояниями Go. [265 HTTP-входов](../../testdata/greenplum/requestprocessor/utf16_principals/) · [Проверка установки и восстановления](../../internal/pdprest/principal_utf16_test.go)

На границе Goja `vmText` и `scriptText` сохраняют точные значения между JS и Go. Настройка штатного `JSON.parse` передаёт строковые токены без потери кодовых единиц и сохраняет исходный порядок вызовов reviver. Для глобальных объявлений действует opt-in режим JSR-223, а VM каждого запроса получает собственную область переменных. При сравнении ссылок на Java-строки проверяется доступность идентичности. Сравнение содержимого использует исходные строки и таблицы закреплённого JDK 17 для `equalsIgnoreCase`. [Код строкового моста](https://github.com/mmarti42/port/blob/89948675feb891abf72562917f5170c89583d411/internal/policyevaluator/script_strings.go) · [Происхождение и изменения Goja](../../internal/thirdparty/goja/PROVENANCE.md) · [Команды и границы](verification.md#имена-utf-16-и-bindings-в-скриптах)

## Политики до назначений тегов

[TagBootstrapOracle](../../oracle/deltas/TagBootstrapOracle.java) проверяет настоящий `EmbeddedResourcePolicySource` и 20 публичных ответов. Используются пять форм документа и два места объявления enricher, затем два ресурса. Ресурсные ACCESS/mask/filter продолжают действовать без назначений. Теговые результаты появляются после назначения CLASSIFIED. [Go-регрессия](../../internal/policystore/tag_bootstrap_test.go) дополнительно удерживает View, устанавливает назначения и восстанавливает кеш. Отсутствие документа и ошибка получения документа проверяются раздельно.

[TagAdminRefreshOracle.conditionalTagDownloads](../../oracle/deltas/TagAdminRefreshOracle.java) вызывает подлинные Admin client/retriever/enricher Java через локальный HTTP-стенд. [Go-переходы](../../internal/refresher/tag_admin_test.go) проверяют cold 304, назначение v7, последующие 304/403/404/500/204, новую policy v12, перезапуск, полный пустой v8 и удаление сервиса. [Выбор поставщика](../../internal/policystore/tag_download_test.go) отделяет Admin от файлового и отключённого retriever.

Открытое различие относится к cold tag 403/500 без документа. Java активирует plain grant, Go остаётся неготовым и возвращает ошибку. Тёплые назначения сохраняются с отдельной диагностикой HTTP. При service-marked policy 404 Java оставляет отдельный теговый файл на диске, Go очищает единый кеш. Tag-only 404 не равен удалению поколения. Эти различия не учитывать как совпавшие решения.

## Пустые UserStore и сохранение атрибутов

[UserStoreDedupOracle.initialUserStoreDocuments](../../oracle/userstore/UserStoreDedupOracle.java) и [Go bootstrap](../../internal/refresher/userstore_dedup_test.go) читают девять строк [dedup.json](../../testdata/greenplum/userstore/dedup.json). Две загрузки каждой строки и дополнительное заполнение кеша дают 57 проверок трёх SELECT. Сравниваются отсутствие документа, JSON `null`, `{}`, отсутствующие и пустые карты, версии −1/0/7 и восстановление прежней v7 после временной −1.

Сохранять различие nil-документа и присутствующего документа с null-картой атрибутов. Версия −1 не записывается в Java cache. Пустые карты версии 0 исключаются при сериализации, поэтому перезапуск меняет результат чтения `USER.team`. Старый [publicDecisionsAcrossReadersAndCache](../../oracle/userstore/UserStoreDedupOracle.java) остаётся отдельной регрессией дедупликации и порядка.

## Итоговая identity и порядок проверок

[PrincipalMappingOracle](../../oracle/requestprocessor/PrincipalMappingOracle.java) и [Go-регрессия](../../internal/authz/principal_mapping_test.go) используют [103 запроса в 20 профилях](../../testdata/greenplum/requestprocessor/principal_mapping.json). Прежние 59 входят в этот набор. Проверяются повторяющийся email, Java hash-коллизия `Aa`/`BB`, `dedup.strings`, case/RegEx групп, merge/replace, роли, null и пустая строка. В email-индексе сравнивать последнюю посещённую запись после реальной нормализации UserStore.

[ContinuedPrincipalOracle](../../oracle/requestprocessor/ContinuedPrincipalOracle.java) проверяет [16 полных ответов](../../testdata/greenplum/requestprocessor/continued_principal_results.json) на [общих запросах](../../testdata/greenplum/requestprocessor/continued_principals.json). Пользователь и группы повторно преобразуются для permission/subresource, найденные роли продолжают участвовать. Новый access в Multi начинает с исходной identity. [Go-регрессия](../../internal/authz/continued_principals_test.go) сравнивает весь JSON.

Для null-группы отдельно проверять [делегирование до препроцессора](../../internal/pdprest/null_groups_test.go). Null не превращается в пустую строку. Ошибка mapper зависит от реального строкового элемента и включённых преобразований.

## Регистр имён JDK 17

[NameCaseOracle](../../oracle/requestprocessor/NameCaseOracle.java) сопоставляет Locale.ROOT и en_US. Корпус содержит 2 224 128 lower/upper преобразований 1 112 064 допустимых скаляров, 12 490 составных имён и ещё 8 896 512 проверок контекста сигмы. Это проверки функции преобразования имени. [13 lower](../../testdata/greenplum/requestprocessor/case_lower_access.json) и [7 upper](../../testdata/greenplum/requestprocessor/case_upper_access.json) запросов отдельно подтверждают effective identity и политику Greenplum. Тест `localeContextScalars` использует методы `String.toLowerCase` и `String.toUpperCase` JDK 17 для проверки всех 1 112 064 скаляров в контексте турецкой и литовской точки. [Корпус локалей](../../testdata/greenplum/requestprocessor/name-locale/) содержит 20 Greenplum-запросов для пользователей и групп. `verify-pdp` воспроизводит их в четырёх отдельных JVM с языками en, tr, az, lt. `TestGreenplumPrincipalCaseLocaleHTTP` сопоставляет ответы Go с эталоном после загрузки политик и восстановления из кэша.

Данные находятся в [name_case.json.gz](../../testdata/greenplum/requestprocessor/name_case.json.gz) и [name_sigma_words.gz](../../testdata/greenplum/requestprocessor/name_sigma_words.gz). [Основная Go-регрессия](../../internal/requestprocessor/name_case_test.go) и [контекст сигмы](../../internal/requestprocessor/name_sigma_test.go) используют те же входы. Изменение Unicode в Go само по себе не меняет эталон JDK 17.

## Аргументы eval и статическая ошибка

[Eval-arguments](../../testdata/greenplum/requestscripts/eval-arguments.json) содержит 41 исход Java с 38 совпавшими ответами, 2 install- и 1 runtime-диагностикой неизвестных ctx-методов. Источником служит первый аргумент после вычисления всех операндов слева направо. [Static-syntax](../../testdata/greenplum/requestscripts/static-syntax.json) содержит 19 исходов с 13 совпадениями и 6 явными границами. [Lifecycle](../../testdata/greenplum/requestscripts/syntax-lifecycle.json) проверяет 20 публичных ответов full/delta, инверсию шаблона, mask/filter и восстановление исправленного условия.

[DirectEvalOracle](../../oracle/condition/DirectEvalOracle.java), [StaticConditionLifecycle](../../oracle/deltas/StaticConditionLifecycle.java) и [Go-регрессия](../../internal/policystore/static_condition_test.go) сравнивают настоящую оценку. [Инициализация контекста](../../internal/policyevaluator/script_eval_test.go) остаётся обязательной и для плохо сформированного статического условия. Нельзя заменить эту ветку безусловным false до обогащения.

## Фактический результат шаблона и исходное ожидание

Из 45 ожиданий неизменённого [RangerRequestExprResolverTest](../../oracle/pdp/src/RangerRequestExprResolverTest.java) 41 совпало с Rhino 1.9.1. Четыре отсутствующих свойства реально дают `undefined` вместо ожидаемого `""`. [Общие входы](../../testdata/apache/requestscripts/resolver.json) сохраняют оба значения. Go совпал с 45 фактическими результатами Java. Оригинальный тест не исправляется ради зелёного результата.

[Statement completion](../../testdata/greenplum/requestscripts/outer-completion.json) даёт 40 наблюдений. Совпали 38 строк, ещё две границы относятся к идентичности Java NativeArray и объявлению var внутри direct eval. [Go-проверка](../../internal/policyevaluator/request_script_test.go) различает объявление внешней переменной, выражение со значением undefined и ошибку отдельного фрагмента. Отдельно четыре неизменённых метода [TestRangerValidityScheduleConditionEvaluator](../../oracle/pdp/src/TestRangerValidityScheduleConditionEvaluator.java) прошли в Java. [15 утверждений Go](../../internal/policyevaluator/validity_upstream_test.go) проверяют те же условия.

## Nullable groups в скриптах

[PrincipalMappingOracle.nullableGroupScripts](../../oracle/requestprocessor/PrincipalMappingOracle.java) и [TestNullableGroupScripts](../../internal/authz/principal_mapping_test.go) сравнивают 196 публичных исходов на [общем fixture](../../testdata/greenplum/requestprocessor/null_group_scripts.json). Этот набор учитывается отдельно от 103 identity-запросов. Проверены сырой набор групп, null/пустая строка, порядок строк с коллизиями, JSON-prelude, ленивые membership-проверки и ошибка сортировки JDK 17.

Подготовка JSON может завершиться ошибкой до вызова скрипта. При ленивом вызове внутри `ctx.isInGroup` проверен перехват `e.name === 'JavaException'`. Этот корпус не подтверждает доступ к `.message` или `.javaException` пойманного исключения. При переносе сохранять место и порядок ошибки, прежний ctx.result и набор входных групп.
