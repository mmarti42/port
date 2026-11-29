# Синтаксис Rhino в политиках Greenplum

Каждая строка `legacy-loops.json` задаёт отдельную политику для `alice/select` и одну базу. В Java `DirectEvalOracle.greenplumLegacySyntax` использует RangerEmbeddedAuthorizer. Поле `allow` отражает наблюдаемый результат Java. Поле `diagnostic` сохраняет результат первоначальной проверки в Go. Для отдельных политик с вызовом `eval` Go возвращает DENY с причиной и ID/version политики.

Обычная функция `function f(x) expression` получает в Goja тот же AST возврата, что и соответствующая функция с блоком. Проверены вложенные функции, рекурсия, замыкания, callback, `arguments`, получатель метода, тернарный оператор, скобки, запятая и переносы. Параметр парсера включается для исходного текста политики. Парсер Goja со стандартными опциями сохраняет свою грамматику.

В строгом тесте из 57 политик для 55 совпали решение и идентификатор политики Ranger, ещё две вернули предусмотренный отказ по `eval`. В случае `body has invalid if` инструкция `if` стоит на месте возвращаемого выражения верхнеуровневой функции. Ranger устанавливает снимок, при запросе условие даёт false, итоговое решение — DENY с ID −1 и без версии. Go повторяет это поведение. Контрольное дерево с фигурными скобками вокруг `if` используется только для проверки привязок. [Дополнительные контроли и поддерживаемые объекты](foreach-controls.md)

В `Parser.parseFunctionBody` Rhino 1.9.1 разбирает тело без фигурных скобок вызовом `assignExpr()`. В этой позиции допустимо условное выражение `x ? a : b`. Инструкция `if` допустима внутри блока функции и после завершённого объявления. Проверка Go распознаёт эту ошибку у объявления обычной функции на верхнем уровне, когда парсер восстановил инструкцию `if` и выдал одну ошибку. В независимом корпусе проверены 16 политик. Восемь ошибочных функций подтверждают DENY, семь корректных вариантов подтверждают ALLOW и DENY, ещё один тест проверяет отказ по `eval` в ошибочном теле. В Java все 16 запросов проверяет `DirectEvalOracle.greenplumExpressionClosureIf`. SHA-256 файла `org/mozilla/javascript/Parser.java` — `913f4209464726be835d8ea1871c6de072b635ad191a660a3482c969e2d773c2`. [Политики и ожидаемые результаты](legacy-closure-if.json) · [Архив исходников Rhino 1.9.1](https://repo.maven.apache.org/maven2/org/mozilla/rhino/1.9.1/rhino-1.9.1-sources.jar)

В Rhino `for each` читает значения перечислимых свойств. На разреженном массиве он пропускает пропуски, а на обычном объекте учитывает унаследованные свойства. Изменение значения ещё не посещённого ключа видно при следующем шаге. Две функции, созданные в `for each(let x in [2,3])`, обе вернули `3`. Унаследованный getter прочитал поле объекта-прототипа, а скрытое собственное свойство позволило посетить одноимённое перечислимое свойство прототипа. Эти случаи требуют отдельных правил перечисления Rhino. [Входные выражения и решения](legacy-loops.json)

```sh
docker compose run --rm dev go test -count=1 ./internal/policystore -run TestGreenplumLegacySyntax
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/policystore -run 'TestGreenplum(LegacySyntax|ExpressionClosureIf)$'
docker compose run --rm dev go test -count=1 ./internal/scriptcheck -run TestRhinoExpressionClosureParserOption
docker compose --profile verification run --build --rm parity
```
