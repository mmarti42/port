# TODO — порт Apache Ranger PDP на Go для Greenplum 6

Обновлено 29 ноября 2026 года. Эталон — Apache Ranger 2.9.0, commit `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. Сборку, сравнение с Java и тесты выполняем в Docker. Пользовательское SQL-расширение GP6 интегрируем отдельно, когда будет доступно.

## Где остановились

- [x] Для исторических дат в атрибутах тегов совпали 13 068 разборов по 594 часовым поясам и 50 HTTP-ответов по политикам Greenplum. До исправления расходились 20 ответов. [Оба штатных формата и проверка конфигурации](testdata/greenplum/tag-dates/README.md)

- [x] Перенесены `String.prototype.isWellFormed` и `toWellFormed`; поле `action` доходит до скрипта с исходными единицами UTF-16. Проверено на 107 публичных запросах до и после восстановления кеша. [Примеры](testdata/greenplum/requestscripts/well-formed/README.md)

- [x] Условия с `Math.f16round` работают после загрузки и восстановления кеша. Сверены 64 полных HTTP-ответа Ranger и 266 256 числовых результатов Rhino. [Политики и команды](testdata/greenplum/requestscripts/math-f16round/README.md)

- [x] Исправлено сравнение имён ресурсов по регистру Java. Проверено на 106 ответах `authorize` и `permissions` и на 20 184 сравнениях строк с Apache Commons Lang. [Данные и запуск](testdata/greenplum/resource-paths/README.md)

- [x] Проверены обход имён групп через `UGNAMES`, подсчёт и проверка членства. Для этих 36 запросов совпали полные ответы. Отдельно закреплены 42 запроса, где перебор свойств Java-объекта в Go возвращает HTTP 500. [Сравнение](testdata/greenplum/requestscripts/foreach-controls.md)

- [x] На 315 ответах исходного Ranger проверено, как загрузка UserStore и восстановление кеша меняют JS-сравнение имён по ссылке. Порт сообщает о неизвестном происхождении строки для неподтверждённых путей. [Результаты по 15 профилям](oracle/experiments/http-string-identity/email-sources/README.md)

- [x] Проверена совместная загрузка политик, тегов, ролей и UserStore из исходного `TestRangerBasePlugin`, в том числе права на Greenplum после перезапуска. [Тесты](testdata/greenplum/base-plugin/README.md)

- [x] Версия IANA 2026e воспроизведена в нативном бинарнике и в Docker-образах. Сверены 594 допустимых пояса и 48 полных ответов на границах окон. [Проверки](testdata/greenplum/timezones/README.md)

- [x] Подключён исходный `MacroProcessorTest.testMacros`. На десяти запросах проверены подстановки в JS рядом с комбинируемыми знаками и обычная проверка группы Greenplum. [Политики](testdata/greenplum/embedded/macro-boundaries.json)

- [x] Сравнение `ctx.getUser() === ctx.getAction()` воспроизводит 621/621 публичный HTTP-ответ Ranger, а также восемь запросов разных форм. Прямой нативный вызов без сведений о строковых ссылках сохраняет диагностику. [Проверка на настоящем REST Ranger](oracle/experiments/http-string-identity/README.md)

- [x] После смены валидной схемы сервиса поведение ранее известных имён Greenplum проверено отдельно в работающем PDP и после перезапуска. [Полное имя sequence и права](testdata/greenplum/embedded/valid-typed-trees.md)

- [x] Для временных условий JavaScript и двух стандартных форматов дат в тегах проверены 528 календарных наблюдений и 48 публичных ответов до и после восстановления. [Данные](testdata/greenplum/requestscripts/date-calendar/README.md)

- [x] Выбор маски и фильтра проверен после загрузки, дельты и восстановления кеша, включая приоритет политики с пустым или отсутствующим типом маски. [Сценарий](testdata/greenplum/embedded/typed-results.md)

- [x] Расширена поддержка Java Pattern для имён, в которых предыдущее преобразование оставило непарную единицу UTF-16. Сверены 19 152 комбинации и 24 HTTP-запроса при установке и восстановлении снимка. [Тестовые входы](testdata/apache/requestprocessor/compound_utf16.json)

- [x] Для JS-методов `isAccessTimeBefore/After/Between` добавлены короткие имена поясов JDK и исправлен разбор смещений `GMT`. Сверены 38 полных ответов Ranger. [Политики](testdata/greenplum/embedded/script-time-zones.json)

- [x] Исправлена загрузка расписаний с датой вида `2027/2/3 4:5:6`. Для трёх форматов даты с Ranger сверены решения и метаданные на обеих границах и рядом с ними. [Политики](testdata/greenplum/embedded/schedule-dates.json) · [Проверки](docs/agents/verification.md)

- [x] Сверены шаблоны имён и путей Greenplum. Apache Commons IO и Go дали одинаковые 39 270 результатов на общем наборе. Для `authorize`, `permissions` и `authorizeMulti` сверены 66 запросов, включая повторный запуск в Go из кеша. Шесть методов исходного Ranger отдельно проверяют Java-индекс, сравнение репозиториев, контекст и кеш. Режимы элемента `SELF_OR_CHILD` и `SELF_OR_PREFIX` доступны внутреннему Java-индексу. [Примеры для политик](docs/users/policies.md#шаблоны-имён-ресурсов) · [Границы и команды](testdata/greenplum/resource-paths/README.md)

- [x] Подключены 38 методов четырёх исходных классов Apache для схемы сервиса, тегов и обновления политик. Для Go отдельно сверены шаблоны ресурсов, нормализация прав, назначения тегов и версии после каждого обновления. [Команды сравнения](docs/agents/verification.md#модель-сервиса-теги-и-обновление-политик)

- [x] Опубликован `582d859`. Общий Docker-прогон дал 1934/1934 решений, 10/10 назначений тегов, 29/29 ACL и permissions, 172/172 ответов embedded. Прошли ещё 35 методов из 11 исходных классов Apache. [Протокол](docs/verification-6e993c1.json) · [Реестр исходных тестов](docs/agents/ranger-tests.json)
- [x] Загрузка ролей различает первый опрос с версией −1, полученный пустой JSON-снимок и HTTP 304 после принятой версии. В последнем случае сохраняется прежнее членство. [Как проверить на своём Ranger](docs/users/operations.md)
- [x] На дереве `412f7de` завершены проверки UTF-16 и JSR-223. С Java сверены 265 HTTP-запросов с именами и 156 скриптовых HTTP-запросов, в Go они повторены после восстановления кеша. Прошли полный Docker-прогон с Java, race, vet, MIT KDC, чтение Ranger Admin и автономные тесты с отключённой сетью. [Протокол](docs/verification-412f7de.json)

## Текущая итерация

1. **Аудит.** На работающем `ranger-pdp` проверены три HTTP-запроса и три реально записанные строки JSONL. Для `alice` на `analytics/public/orders` вышли `select → result=1`, `insert → result=0` и одно событие `insert → result=0` для совместного запроса. У всех политика `101`, версия `7`. Тип права передан в `action`. Доступны файл и stdout; без `-audit-file` сервер не устанавливает приёмник. При записи в `/dev/full` сервер вернул те же три решения и записал три ошибки доставки в служебный лог. Девять входов сверены с Ranger 2.9.0 в памяти, JSON, файле и stdout. Отдельно проверены причина отказа Go и ссылка на политику. Дополнительно сверены 40 событий с именем кластера, включая пустое значение и переопределение в запросе. [Матрица](testdata/greenplum/audit/cluster-names.json) [Эталон аудита](testdata/greenplum/audit/README.md) [Формирование события](internal/audit/event.go) · [Группировка и запись](internal/audit/handler.go) · [Тест по ожиданиям Apache](internal/authz/audit_test.go)
2. **Атрибуты пользователей.** Проверено включение `RangerUserStoreEnricher` по умолчанию, по ссылке на атрибут и при чтении групп либо обработке email. Для полной или частичной загрузки и восстановления кеша сверены 116 решений в 17 конфигурациях Apache. Отдельно проверены 37 входов обнаружения ссылок в политике. [Снимки и профили](testdata/greenplum/plugin_options/implicit_users/README.md)
3. **Теги при холодном старте.** С пустым кешем и первым tag 403/500 Java применила ресурсный grant к таблице `held`. После получения тегов тот же запрос запретила политика 203. Go в первом случае сообщает о неготовности. Это открытое различие. При уже принятой v7 обе реализации сразу применяют новую ресурсную политику, даже если JSON тегов оборван. Сверены отзыв доступа, теговые ALLOW и DENY, сохранение старого поколения у текущего запроса и восстановление кеша. [Переходы и результаты](docs/users/operations.md)
4. **Оригинальные тесты Ranger.** Для остальных классов из реестра выбирать методы с наблюдаемым результатом в Greenplum. Для всех 39 ресурсов из производных ACL-наборов сверены сырые ACL и публичные ответы `/permissions`, включая 12 ресурсов Apache с масками и фильтрами. [Реестр и команды](docs/agents/verification.md)

## Самостоятельный запуск

Из корня репозитория `docker compose run --rm dev` запускает Go-тесты на локальных данных. `docker compose --profile verification run --rm --build parity` сравнивает Go с Java Ranger из тестового образа. Обоим режимам доступны файловые снимки и встроенные тестовые HTTP-серверы. Политики можно передать напрямую в CLI, даже если Greenplum, веб-панель Ranger и служба PDP остановлены.

```sh
docker compose run --rm dev sh -ec 'go run ./cmd/check-access -service gpdb_dev -policies testdata/greenplum/greenplum_access.json < docs/examples/access-select.json'
```

Для запуска без внешней сети заранее загрузите образы и модули Go на нужной машине. Затем подключите [конфигурацию Docker для автономного запуска](docs/examples/compose.offline.yaml). Она оставляет контейнеру loopback для локальных HTTP-тестов.

```sh
docker compose -f compose.yaml -f docs/examples/compose.offline.yaml run --rm --pull never dev
docker compose -f compose.yaml -f docs/examples/compose.offline.yaml --profile verification run --rm --no-deps --pull never parity
```

## JavaScript в политиках Greenplum

Встроенный `eval` запрещён. Критерий приёмки — установка снимка и мотивированный DENY на запрос, попавший под такую политику, в том числе после обновления и восстановления кеша. Корпусы Rhino и SpiderMonkey сохраняют исходные результаты для сравнения движков. [Контракт](docs/users/policies.md#запрет-javascript-eval) · [Эксперимент с движками](oracle/experiments/spidermonkey/README.md)
- [x] Сверены повторные чтения строковых полей и строк из контекста запроса. Для двух одинаковых текстов в независимых полях эталон различает общую Java-ссылку и два объекта. Go сохраняет явную диагностику при неоднозначности. [Контракт и результаты](testdata/greenplum/requestscripts/string-identities/README.md)
- [x] Для Rhino `for each` воспроизведены перечисление значений обычных JS-объектов, обход прототипа и захват переменной цикла. Обход Java-объекта возвращает явную диагностику при запросе. Членство в группе проверяется через `ctx.isInGroup(...)`. [Дополнительные контроли](testdata/greenplum/requestscripts/foreach-controls.md)
- [x] Сверены обращения к отсутствующему JavaScript-имени в условиях ACCESS, маски и фильтра строк. Проверены 66 публичных ответов и 12 ресурсов исходного Apache ACL-теста. [Политики Greenplum](testdata/greenplum/embedded/absent-identifiers.json) · [Исходный тест ACL](testdata/apache/policyengine/test_aclprovider_mask_filter.json)

## Когда считать порт принятым

Для поддерживаемых входов сравниваем решение, ID и версию политики, аудит, ACL/permissions, выбранную маску или фильтр и поведение после обновления или восстановления снимка. Зафиксированная диагностика оставляет соответствующий пункт открытым. Числа независимых корпусов нельзя складывать в процент готовности. [Матрица охвата](docs/GREENPLUM-6-COVERAGE.md) · [Критерий и протоколы](docs/status.md)
