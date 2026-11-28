# События аудита Greenplum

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

`TestAuditFilePreservesDecisionReason` использует политику Go из `embedded/eval-policy.json`. Через HTTP он проверяет запросы пользователя `reader`, затем читает доставленные события. Для `select` на `database:eval_true` событие содержит `result=0`, `policy=4100`, `policy_version=7` и `reason="JavaScript eval is disabled"`. Для `database:safe` событие содержит `result=1`, `policy=4105`, `policy_version=7` и `reason=null`. Это отдельная проверка правила Go. [Команды запуска](../../../docs/agents/verification.md#аудит)
