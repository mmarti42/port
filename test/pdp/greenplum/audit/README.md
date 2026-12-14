# События аудита Greenplum

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

## Режим аудита сервиса

Корпус сверяет шесть запросов CONNECT по 14 вариантам снимка сразу после загрузки и после восстановления кеша. В каждом из 168 наблюдений проверяются полный ответ авторизации, число событий и поля пользователя, ресурса, права, решения, ID и версии политики. [Входы](modes/inputs.json) · [Ответы Ranger](modes/expected.json)

В обычном режиме явный DENY по политике 101 даёт запись с номером политики, а отказ пользователю без права на том же ресурсе даёт запись с ID −1. Для разрешённого CONNECT к базе `quiet` с выключенным аудитом у политики события нет. Пустой репозиторий без тегов даёт `NOT_DETERMINED` и событие, при `audit-none` событие исчезает.

```sh
docker compose run --rm dev go test -count=1 ./internal/authz -run '^TestGreenplumAuditModes$'
```

## Назначенные теги

Поле `tags` в записи аудита содержит массив строк. Каждая строка — отдельный JSON-объект с именем тега, непустыми картами `attributes` и `options` и типом совпадения `matchType`. Один тег, назначенный и схеме, и её таблице, может дать две разные строки с `ANCESTOR` и `SELF`. Порядок во внешнем массиве зависит от обхода множества. Для ресурса без назначений файл содержит `"tags":[]`. [Входной документ тегов](tag-events/tags.json) · [Эталонные события и решения](tag-events/expected.json)

На запросе к `warehouse/sales/prospects` Ranger записал восемь строк. У тега `FIGURES` числовое значение `options.number` записалось как `7.0`. Символы `<`, `&` и текст Unicode сохранились внутри JSON-строки. Периоды действия фильтруют теги до записи. Само поле `validityPeriods` в строку не попадает. Если исходная политика хранит расписание текстом в `options.TAG_VALIDITY_PERIODS`, этот текст входит в `options`.

Десять вызовов `authorize` проверены после загрузки из embedded-ресурса и после перезапуска с четырьмя сохранёнными снимками и недоступным источником. Сравнивается весь ответ об авторизации. В событии сравниваются ресурс, решение, номер политики и точный текст каждой строки тега. Java проверяет захваченное событие, сериализацию `MiscUtil` и запись `FileAuditDestination`. Go сравнивает событие до записи и строку из файла JSONL.

При штатном `dedup.strings=true` Ranger пересобирает верхние карты атрибутов и параметров в Java HashMap. При `ranger.authz.default.dedup.strings=false` в этом наборе сохраняется порядок ключей источника. Одна настройка меняет точный текст тегов в пяти из десяти событий. Обе фазы проверены при обоих значениях настройки, всего 40 наблюдений. CLI Go принимает `-dedup-strings=false`. [Эталон при отключённой дедупликации](tag-events/expected-no-dedup.json)

В каждой фазе получено пять ALLOW, пять DENY и 43 строки тегов. У `customers.contact_info` два одинаковых назначения `EMPTY` дают одну строку. Для двух тегов `NULLABLE` с атрибутами `{"label":null}` и `{"label":""}` сохраняются обе строки.

```sh
docker compose run --rm dev go test -count=1 ./internal/authz -run TestGreenplumTagAudit
docker compose --profile verification run --rm --build parity
```

Сравнение тегов проверяет также `RangerTagForEval.equals`. Вложенные карты с разным порядком ключей считаются равными. Число и строка, порядок элементов массива, знак нуля, пустое и отсутствующее значение, разные единицы UTF-16 могут менять равенство. [Входы для Java и Go](tag-events/equality.json)

## Имя кластера

Если в `context.additionalInfo` отсутствует `clusterName` или указано `null`, в событие попадает настроенное имя кластера. По умолчанию это пустая строка. Переданная в запросе строка, в том числе `""`, имеет приоритет. В Go значение по умолчанию задаёт `ranger-pdp -cluster-name`.

В Ranger Embedded свойство `ranger.authz.default.access.cluster.name` задаёт общее значение. Его последовательно переопределяют `ranger.authz.servicetype.greenplum.access.cluster.name`, `ranger.authz.service.gpdb_dev.access.cluster.name` для сервиса `gpdb_dev` и `ranger.plugin.greenplum.access.cluster.name`. Когда значение `access.cluster.name` пусто, плагин использует `ambari.cluster.name` при наличии такого свойства. [40 комбинаций конфигурации и запроса](cluster-names.json)

Исходное расхождение `null` и `""` зафиксировано для версии `412f7de`. Теперь каждое имя сверяется в объекте события Ranger, JSON и файле JDK, а также в файле работающего Go PDP. Непарная единица UTF-16 сохраняется в событии и заменяется на `?` при записи в файл. [Исторический протокол](verification.json)

## Строки UTF-16

Эталон использует Apache Ranger 2.9.0 из закреплённого образа, настоящий RangerEmbeddedAuthorizer, RangerAuthzAuditHandler, provider.MiscUtil, destination.FileAuditDestination и JDK 17 System.out с UTF-8.

Девять входов различают непарные D800/D801/DC00/DFFF, настоящий FFFD, три FFFD, вопросительный знак, supplementary pair и обычный ASCII. В памяти Event и JSON-строке MiscUtil сохраняются исходные UTF-16 units. Файловый writer и stdout меняют непарную единицу на ASCII вопросительный знак. Исходное имя xD800 разрешено, x? и xFFFD запрещены. Эти имена остаются различными в авторизации, даже когда файловая доставка теряет исходную единицу.

`utf16-events.json` хранит девять запросов, полные решения и кодовые единицы имени. При каждом запуске `verify-pdp` Java передаёт запросы в Ranger, записывает события в `/results/audit-utf16` и сравнивает результат с этим файлом. В сравнение входят имя в памяти, в строке JSON, в реальном файле и на stdout. UUID и имя хоста меняются между запусками.

`audit.NewJSONSink` сохраняет JSON значение как MiscUtil до FileWriter. `audit.NewFileSink` повторяет преобразование JDK UTF-8 writer. Сервер -audit-file PATH и -audit-file - используют файловую/потоковую границу. Для stdout эталон — исходный JSON MiscUtil через JDK System.out, произвольные Log4j appenders этим тестом не подтверждены.

Тесты проверяют память/JSON/файл, настоящий HTTP handler и настоящий server run с обоими значениями -audit-file. Ошибка записи /dev/full отдельно сравнивается с запуском без sink по полным HTTP-результатам SELECT/INSERT/mixed. Такой отказ записывается в диагностический лог, решение доступа сохраняется.

`TestAuditFilePreservesDecisionReason` использует политику Go из `embedded/eval-policy.json`. Через HTTP он проверяет запросы пользователя `reader`, затем читает доставленные события. Для `select` на `database:eval_true` событие содержит `result=0`, `policy=4100`, `policy_version=7` и `reason="JavaScript eval is disabled"`. Для `database:safe` событие содержит `result=1`, `policy=4105`, `policy_version=7` и `reason=null`. Это отдельная проверка правила Go. [Команды запуска](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/docs/agents/verification.md#аудит)
