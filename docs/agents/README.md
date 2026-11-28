# Карта для агента

Рабочий критерий — [одинаковый наблюдаемый результат](../GREENPLUM-6-COVERAGE.md) при одинаковых допустимых политиках, определении Greenplum-сервиса, настройках, контексте и истории обновлений. Это универсальная цель порта. Набор зелёных примеров является доказательством конкретных ветвей. Открытые сочетания требуют дальнейшего подтверждения.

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

[Transform engine](../../internal/transformpolicy/engine.go) выбирает DATAMASK/ROWFILTER. [Шаблоны](../../internal/policyevaluator/expressions.go) вычисляют request expressions, [script runtime](../../internal/policyevaluator/script.go) — условия, [проверка привязок](../../internal/policystore/conditions.go) — допустимость до публикации.

Сверяйте тип и содержимое результата, условие маски, значение, фильтр, ID/версию и взаимодействие с ACCESS. Возвращённое выражение не означает исполненное преобразование SQL.

[Resource ACL repository](../../internal/resourceacl/repository.go) и [публичные permissions](../../internal/authz/permissions.go) описывают другую операцию, чем authorize. Сырые условия записей могут оставаться conditional при выключенном исполнении условий. Роль может раскрыться один раз при первом чтении summary.

## Где искать upstream

[Реестр](../RANGER-2.9.0-INVENTORY.tsv) содержит путь, роль файла, commit и SHA-256. Искать сначала через `rg`, затем читать Java-метод, вызывающие методы, конфигурацию и исходный тест. Закреплённый [Apache tree](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e) является внешней точкой входа.

Перенос пути до проверяемого результата и правила записи доказательств — в [verification.md](verification.md). Продолжение работы с документацией — в [maintenance.md](maintenance.md).

## Дополнения среза 3df4178

| Область | Где повторять и что подтверждено |
|---|---|
| Typed hierarchy и восстановление кеша | [TypedDefinitionOracle](../../oracle/deltas/TypedDefinitionOracle.java), [Go-регрессия](../../internal/authz/typed_definition_test.go) и [стадии](../../testdata/greenplum/evaluator-state/typed-definition-checks.json). 60 запросов проверяют отсутствие typed hierarchy после дельты и restart, retained policies, зоны и теги. ACCESS и permissions сохраняют свою семантику |
| Отключение обработчиков | [ProviderSwitchOracle](../../oracle/deltas/ProviderSwitchOracle.java) и [Go-регрессия](../../internal/policystore/provider_switch_test.go). 24 сочетания тегов, пользовательских атрибутов и геолокации проверяют общий флаг и `enricherOptions.IsEnabled` в ресурсном и теговом определениях |
| Пустые совпадения Java Pattern | [EmptyAssertionOracle](../../oracle/requestprocessor/EmptyAssertionOracle.java) и [корпус](../../testdata/apache/requestprocessor/empty_assertions.json.gz). 7 714 наборов позиций UTF-16, whole match, find и replacement. Все позиции совпали, 6 028 результатов представимы в Go, 1 686 вставок создают одиночный суррогат и дают явную диагностику. Восемь запросов Greenplum проверяют итоговое имя и политику |

Эти независимые наборы дополняют доказательства из [status.md](../status.md). Они учитываются со своим входом и стадиями.

## Прямой eval, загрузчики и каноническая эквивалентность

- Статический direct `eval` проходит общий AST-checker до компиляции. Реальное исполнение делает закреплённый Goja с проверенным AST в месте вызова. Внешние локальные привязки и вложенные литералы участвуют в проверке. [Происхождение Goja](../../internal/thirdparty/goja/PROVENANCE.md), [публичная регрессия](../../internal/policystore/script_eval_test.go), [Java-эталон](../../oracle/condition/DirectEvalOracle.java) и [62 общих входа](../../testdata/greenplum/requestscripts/direct-eval.json) фиксируют 41 совпавший ответ и 21 явную диагностику. Это не означает исполнения динамического кода.
- Канонические классы `(?c)` используют закреплённые данные JDK 17. Основной RegEx-корпус теперь требует 310 007 точных результатов и 5 049 диагностик. [Отдельный корпус](../../testdata/apache/requestprocessor/canonical_cases.json.gz) проверяет 170 177 полных совпадений и 4 872 поисковых случая, включая исходное написание и UTF-16. Детали оставшихся ограничений находятся в [описании корпуса](../../testdata/apache/requestprocessor/README.md).
- Переключатели retriever сохраняют сами enrichers и явные данные. [TagRetrieverSwitchOracle](../../oracle/deltas/TagRetrieverSwitchOracle.java) и [UserRetrieverSwitchOracle](../../oracle/deltas/UserRetrieverSwitchOracle.java) проверяют штатную конфигурацию Java. [Go для тегов](../../internal/policystore/tag_retriever_switch_test.go) и [Go для пользователей](../../internal/refresher/user_retriever_switch_test.go) дополнительно проверяют refresh/cache и происхождение документов.
