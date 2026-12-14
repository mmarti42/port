# Повтор специальных атомов перед границей графемы

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

В профиле `line` преобразование имени заменяет совпадение `\R+\b{g}` на `END`. Имя `alice\r\n` здесь означает строку с реальным CRLF на конце. JDK читает CRLF как одну итерацию, и Ranger ищет имя `aliceEND`. В имени `alice\r\nZ` составная граница проверяется после успешного повтора с учётом позиции `Matcher.last`. На этом входе Java оставляет имя целиком.

| Профиль | Шаблон | Результат на `alice\r\n` | Права |
| --- | --- | --- | --- |
| `line` | `\R+\b{g}` | `aliceEND` | ALLOW на `mapped` по 58671, DENY на `original` |
| `atomic` | `\R+\n\b{g}` | Исходное имя | ALLOW на `original` по 58672, DENY на `mapped` |
| `alternation` | `(?:\r\n\|[\r\n])+\n\b{g}` | `aliceEND` | ALLOW на `mapped` по 58671, DENY на `original` |

У специального атома `\R` завершившаяся итерация потребила оба символа CRLF. В профиле `alternation` группа при откате может выбрать другую ветвь и оставить LF для следующего атома. Apache Ranger 2.9.0 проверил SELECT для пользователя и UPDATE для группы, включая обычное имя, CRLF внутри имени и конечный разделитель строк U+2028. Получено 24 ALLOW и 24 DENY, а Go сверяет каждое решение после установки снимка и после восстановления кеша. До изменения Go отклонял установку профилей `line` и `atomic`. [Ответы Apache Ranger](line-http.json) · [Политики](line-policies.json)

В корпусе JDK/Ranger проверяются 134 выражения, 40 входов и восемь дополнительных пар для поиска и замены. Всего 5 360 наблюдений охватывают повторы `\R`, `\X`, начальных и конечных якорей, обычных и графемных границ, а также канонических классов, включая входы с одиночными суррогатами. `TestQuantifiedJavaLineEndingAtGraphemeBoundary` требует успешного выполнения `\R+\b{g}` на CRLF в обычном и строгом режимах. [Корпус](../../../apache/requestprocessor/grapheme_special_atoms.json)

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/requestprocessor ./internal/pdprest -run '^Test(QuantifiedJavaLineEndingAtGraphemeBoundary|GraphemeSpecialAtomCorpus|GreenplumGraphemeSpecialAtomsHTTP|InvalidBoundaryRuleKeepsUsername)$'
```

Отдельно проверяется синтаксическая ошибка `\B{g}`, которую подтверждает JDK. Исходный Apache Ranger при таком правиле сохраняет имя `alice`. Go воспроизводит это поведение.
