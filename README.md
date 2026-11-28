# Ranger PDP на Go для Greenplum 6

Эталон поведения — Apache Ranger 2.9.0, коммит `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Имена ресурсов и прав задаёт определение сервиса. Модель переносится для всех допустимых политик Greenplum.

## Разработка в Docker

```sh
docker compose run --rm dev
```

Команда запускает Go-тесты. Каталог проекта монтируется в `/src`, кеши компиляции и модулей находятся в Docker volumes.

## Навигация по исходным классам

| Java в Apache Ranger | Go в этом репозитории | Назначение |
|---|---|---|
| `RangerPolicy` и вложенные модели | `internal/model.Policy` | Политики и записи доступа |
| `RangerServiceDef` | `internal/model.ServiceDef` | Иерархии ресурсов и виды доступа |
| `RangerAccessRequestImpl`, `RangerAccessResult` | `internal/model.AccessRequest`, `internal/model.AccessResult` | Вход и выход движка |

Последовательность переноса — эталон Java, правила доступа, обогащение контекста, теги и зоны, скрипты, маскирование и фильтры, аудит, загрузка снимков, REST PDP и интеграционные тесты Greenplum. Сравнение с Java ведётся при одинаковых входных данных и настройках.

В `testdata/apache/` хранятся два неизменённых набора из `agents-common/src/test/resources/policyengine/` исходного коммита Apache. Пять сценариев проверяют приоритеты, десять — роли. Это тесты общего движка. [Исходный код Apache Ranger](https://github.com/apache/ranger/tree/0aad6958efb0bd40b1fcac28a7cab2837e80e20e)
