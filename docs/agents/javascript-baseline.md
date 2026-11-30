# Срез исполнения JavaScript в Go PDP

Тег `js-execution-baseline` указывает на коммит `89948675feb891abf72562917f5170c89583d411`. В этом дереве политики исполнялись в Goja и сравнивались с Apache Ranger 2.9.0 на Rhino. Встроенный `eval` уже был запрещён. Тег закрепляет исходники, Dockerfile для сборки, команды, входы и ожидаемые ответы. [Дерево исходников](https://github.com/mmarti42/port/tree/89948675feb891abf72562917f5170c89583d411)

| Проверка прежней реализации | Что установлено |
|---|---|
| Параметры по умолчанию при деструктуризации, чтение свойств и побочные эффекты | 576 и 52 HTTP-запроса соответственно, каждый до и после восстановления кеша. [Значения](../../testdata/greenplum/requestscripts/binding-defaults/README.md) · [Побочные эффекты](../../testdata/greenplum/requestscripts/binding-effects/README.md) |
| Свойства `ctx` | 330 HTTP-запросов при загрузке и восстановлении. [Входы и результаты](../../testdata/greenplum/requestscripts/ctx-beans/README.md) |
| Дополнительные границы `toSource()` | Из 12 случаев совпали 3. Семь дали HTTP 500 в Go, ещё два были отклонены при загрузке политики. [Поимённый протокол](../../testdata/greenplum/requestscripts/object-source-open/README.md) |
| Сравнение ссылок на строки после загрузки UserStore | В 15 штатных профилях совпали 315 ответов. При ручной передаче материализованных документов совпали 304 из 315. В остальных 11 Go вернул диагностику при сравнении идентичности значений, полученных из JSON boolean. [Протокол источников](../../oracle/experiments/http-string-identity/product-email/README.md) |

Для повтора в отдельной рабочей копии, начиная из корня репозитория, выполните команды ниже. Строгий прогон граничных случаев `toSource()` завершается с ошибкой, показывая зафиксированные девять расхождений.

```sh
git worktree add --detach ../port-js-baseline js-execution-baseline
cd ../port-js-baseline
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v ./internal/pdprest -run '^TestRhinoObjectSourceBoundariesHTTP$'
```

В действующем продукте запрос в области политики с JavaScript получает `DENY` с причиной `JavaScript execution is disabled`. Исторические расхождения в значениях JavaScript больше не блокируют приёмку. Для штатной обработки снимков UserStore, ресурсов, ролей и аудита продолжают действовать проверки по Ranger. [Контракт для пользователей](../users/policies.md#javascript-в-политиках-greenplum) · [Критерий приёмки](../acceptance.md)
