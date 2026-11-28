# Ranger PDP на Go для Greenplum 6

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

## Разработка в Docker

```sh
docker compose run --rm dev
```

Команда запускает Go-тесты. Каталог проекта монтируется в `/src`, кеши компиляции и модулей находятся в Docker volumes.

## Сравнение с Java

```sh
docker compose --profile verification run --rm --build parity
```

Команда собирает оба движка и запускает оригинальные JUnit-методы `testPolicyEngine_PolicyPriority` и `testPolicyEngine_with_roles`. Затем копия того же тестового класса записывает фактические решения Java. Библиотеки движка взяты из официального образа Apache Ranger 2.9.0. Для условий Java использует Rhino, Go — goja. Локальная установка Java или Go не требуется.

Для каждого запроса сравниваются `isAccessDetermined`, `isAllowed`, `isAudited`, `policyId` и `policyVersion`, включая `null`. При расхождении команда выводит имя сценария, поле и оба значения и завершается с ошибкой. Обмен идёт через JSON внутри одноразового контейнера.

## Навигация по исходным классам

| Java в Apache Ranger | Go в этом репозитории | Назначение |
|---|---|---|
| `RangerPolicy` и вложенные модели | `internal/model.Policy` | Политики и записи доступа |
| `RangerServiceDef` | `internal/model.ServiceDef` | Иерархии ресурсов и виды доступа |
| `RangerAccessRequestImpl`, `RangerAccessResult` | `internal/model.AccessRequest`, `internal/model.AccessResult` | Вход и выход движка |
| `RangerPolicyEngineImpl` | `internal/policyengine.RangerPolicyEngine` | Выбор решения и политики, определившей доступ |
| `RangerDefaultPolicyEvaluator` | `internal/policyevaluator.RangerDefaultPolicyEvaluator` | Ресурсы, записи allow/deny, исключения и условия |

Последовательность переноса — эталон Java, правила доступа, обогащение контекста, теги и зоны, скрипты, маскирование и фильтры, аудит, загрузка снимков, REST PDP и интеграционные тесты Greenplum. Сравнение с Java ведётся при одинаковых входных данных и настройках.

В `testdata/apache/` хранятся два неизменённых набора из `agents-common/src/test/resources/policyengine/` исходного коммита Apache. Пять сценариев проверяют приоритеты, десять — роли. Это тесты общего движка. [Исходный код Apache Ranger](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e)
