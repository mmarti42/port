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

Команда собирает оба движка и запускает оригинальные JUnit-методы `testPolicyEngine_PolicyPriority`, `testPolicyEngine_with_roles` и `testPolicyEngin_policyWithAdditionalResources`. Копия того же класса записывает фактические решения Java, в том числе для запросов Greenplum из `testdata/greenplum/`. Библиотеки движка взяты из официального образа Apache Ranger 2.9.0. Для условий Java использует Rhino, Go — goja. Для запуска достаточно Docker с Compose.

Для каждого запроса сравниваются `isAccessDetermined`, `isAllowed`, `isAudited`, `policyId` и `policyVersion`, включая `null`. При расхождении команда выводит имя сценария, поле и оба значения и завершается с ошибкой. Обмен идёт через JSON внутри одноразового контейнера.

## Навигация по исходным классам

| Java в Apache Ranger | Go в этом репозитории | Назначение |
|---|---|---|
| `RangerPolicy` и вложенные модели | `internal/model.Policy` | Политики и записи доступа |
| `RangerServiceDef` | `internal/model.ServiceDef` | Иерархии ресурсов и виды доступа |
| `RangerAccessRequestImpl`, `RangerAccessResult` | `internal/model.AccessRequest`, `internal/model.AccessResult` | Вход и выход движка |
| `RangerPolicyEngineImpl` | `internal/policyengine.RangerPolicyEngine` | Выбор решения и политики, определившей доступ |
| `RangerDefaultPolicyEvaluator` | `internal/policyevaluator.RangerDefaultPolicyEvaluator` | Ресурсы, записи allow/deny, исключения и условия |
| `ServicePolicies` | `internal/snapshot.ServicePolicies` | Чтение полной выгрузки с метаданными, зональными и теговыми политиками |
| `ServiceTags`, `RangerRoles`, `RangerUserStore` | одноимённые типы в `internal/model` | Теги, снимок ролей и атрибуты пользователей и групп |
| `RangerRolesUtil`, `RangerAuthContext` | `internal/model.RoleIndex` | Эффективные роли пользователя с учётом групп, вложенных ролей и группы `public` |

Последовательность переноса — эталон Java, правила доступа, обогащение контекста, теги и зоны, скрипты, маскирование и фильтры, аудит, загрузка снимков, REST PDP и интеграционные тесты Greenplum. Сравнение с Java ведётся при одинаковых входных данных и настройках.

В `testdata/apache/` хранятся три неизменённых набора из `agents-common/src/test/resources/policyengine/`. Пять сценариев проверяют приоритеты, десять — роли, семь — дополнительные наборы ресурсов. Ещё восемь сценариев используют иерархию Greenplum `database → schema → table`. Среди них разрешение на чтение, явный запрет на вставку, одинаковые имена таблиц в разных базах, группы, шаблоны и владелец таблицы. Все 30 проверяют решение PDP до передачи результата в SQL backend. [Исходный код Apache Ranger](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e)
