# Локальный запуск

Чтобы проверить готовый снимок политик Greenplum на C++17, начните с примера SELECT и INSERT в Docker. Там же показано, как передать снимок в библиотеку из приложения. [Сборка, встраивание и проверка доступа](../../cpp/README.md) · [Публичный заголовок C++](../../cpp/include/ranger/engine.hpp)

Чтобы менять политики в работающем Ranger Admin и наблюдать результат через SQL, запустите стенд GP6 с DSM. Воркер обновляет скомпилированные политики, а уже открытое SQL-соединение видит новое решение со следующей проверки. [Запуск Ranger и Greenplum, параметры подключения и проверка обновления](../../greenplum/dsm-runtime/README.md)

Для скачанного определения с собственными именами ресурсов и прав есть [отдельная приёмка serviceDef](service-definition.md). Она создаёт синтетические политики и строго сравнивает настоящий Java HTTP с Go.

Нужны Docker и Compose v2. Команды ниже выполняются из каталога проекта с `compose.yaml`, включая PowerShell. Go и Java на хост устанавливать не требуется.

## Проверить окружение

```sh
docker compose run --rm dev
```

Успешный прогон заканчивается кодом 0 и строками `ok` для пакетов. Подробная сравнительная проверка с Java описана в [агентском комплекте](../agents/verification.md).

Для автономной проверки достаточно локальной копии репозитория и Docker. Работающие Greenplum и Ranger Admin нужны только для интеграции. Первая сборка получает образы и зависимости. Если образы уже собраны и кеш модулей Go заполнен предыдущим запуском на той же машине, тесты можно повторить с отключённой сетью. Контейнер использует loopback для своих HTTP-тестов. [Конфигурация автономного запуска](../examples/compose.offline.yaml)

```sh
docker compose -f compose.yaml -f docs/examples/compose.offline.yaml run --rm --pull never dev
docker compose -f compose.yaml -f docs/examples/compose.offline.yaml --profile verification run --rm --no-deps --pull never parity
```

Для второй команды заранее соберите образ через `docker compose --profile verification build parity`. Внутри него Java и Go получают одни и те же тестовые данные.

## Получить разрешение и запрет

Следующие команды используют контейнер Go и готовые файлы запросов.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/greenplum_access.json < docs/examples/access-select.json'
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/greenplum_access.json < docs/examples/access-insert.json'
```

Первый ответ содержит `isAllowed: true`, `isAudited: true`, `policyId: 101`, `policyVersion: 7`. Во втором ответе `isAllowed: false` с той же политикой. Отказ по политике возвращается обычным JSON-результатом. Ошибка загрузки или оценки завершает команду с ненулевым кодом.

Можно собрать отдельный статический CLI-образ.

```sh
docker compose --profile tools build check-access
```

В PowerShell выполните следующую команду.

```powershell
Get-Content -Raw docs/examples/access-select.json | docker compose --profile tools run --rm -T check-access -service gpdb_dev -policies /data/testdata/greenplum/greenplum_access.json
```

В Bash выполните следующую команду.

```sh
docker compose --profile tools run --rm -T check-access -service gpdb_dev -policies /data/testdata/greenplum/greenplum_access.json < docs/examples/access-select.json
```

Образ монтирует каталог проекта в `/data`. Поэтому путь к снимку внутри него начинается с `/data`. В сервисе `dev` рабочий каталог — `/src`.

## Поднять HTTP PDP

```sh
docker compose --profile pdp up --build -d pdp
docker compose --profile pdp run --rm pdp-client
```

Клиент проверяет два права пользователя `alice` на `table:analytics/public/orders`. Ответ имеет следующий вид.

```json
{"decision":"DENY","permissions":{"select":{"permission":"select","access":{"decision":"ALLOW","policy":{"id":101,"version":7}}},"insert":{"permission":"insert","access":{"decision":"DENY","policy":{"id":101,"version":7}}}}}
```

Порядок ключей JSON незначим. `pdp-client` использует сетевое пространство контейнера PDP. Пример работает через его loopback. Следующая команда останавливает сервер.

```sh
docker compose --profile pdp stop pdp
```

## Дополнительные методы Multi и permissions

Для примеров делегирования предусмотрен отдельный Compose-проект. [Файл настройки](../examples/compose.demo.yaml) добавляет тестового делегата `lab_delegate` и монтирует JSON-запросы клиенту.

```sh
docker compose -p ranger-pdp-demo -f compose.yaml -f docs/examples/compose.demo.yaml --profile pdp up --build -d pdp
docker compose -p ranger-pdp-demo -f compose.yaml -f docs/examples/compose.demo.yaml --profile pdp run --rm --entrypoint sh pdp-client /examples/http-demo.sh
```

Скрипт дополняет существующий `pdp-client` и последовательно выводит ответы `/authorizeMulti` и `/permissions`. Ожидаются `PARTIAL`, затем ACL с правами `alice`. Подробности запросов — в [HTTP-контракте](http.md).

```sh
docker compose -p ranger-pdp-demo -f compose.yaml -f docs/examples/compose.demo.yaml --profile pdp down
```

Для собственных снимков и сервера см. [эксплуатацию](operations.md). Для выбора политики и обязательств — [политики](policies.md).

## Что подтверждает этот запуск

Для приёмки документации чистая копия проекта должна пройти указанные команды в Docker и выдать ALLOW и DENY с нужной политикой и версией. HTTP-пример дополнительно подтверждает контракт клиента.

Критерий приёмки самого порта задан в [матрице Greenplum 6](../GREENPLUM-6-COVERAGE.md). Он требует одинакового наблюдаемого результата на тех же политиках, контексте, методах и последовательностях обновлений. Локальные smoke и зелёные Go/JVM тесты доказывают перечисленные границы PDP. Исполнение обязательств в пользовательском SQL-расширении проверяется отдельно. [Подтверждённое и открытое](../status.md)
