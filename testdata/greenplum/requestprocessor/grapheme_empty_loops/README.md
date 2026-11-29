# Пустая итерация при преобразовании имени

Для правила `(?:a?|b){2,}x|ab\b{g}` JDK завершает повтор сразу, если очередная итерация сохранила смещение. Это возможно до второй итерации. Последующие попытки поиска могут наблюдать изменения `Matcher.last`, оставленные предыдущими ветвями.

| Имя в запросе | Первый вызов JDK `find()` | Имя пользователя или группы, полученное Ranger | Решение HTTP |
| --- | --- | --- | --- |
| `abaab` | Смещения UTF-16 [3, 5) | `aba<ab>` | ALLOW на `last_ab` по политике 58642, DENY на `each_ab` |
| `aba` | Исключение при вычислении границы графемы, `last=3` | `aba` | ALLOW на `original` по политике 58641, DENY на `each_ab` |
| `abaab` с контрольным правилом `ab` | Смещения [0, 2) | `<ab>a<ab>` | ALLOW на `each_ab` по политике 58643, DENY на `last_ab` |

Корпус содержит четыре профиля. Жадный неограниченный повтор `{2,}`, конечный `{2,4}`, ленивый `{2,}?` и буквальная замена `ab` получают восемь имён, три базы и две операции. На имени `abaababaab` неограниченный повтор даёт DENY на `last_ab`, а конечный и ленивый варианты дают ALLOW по политике 58642. Проверяются SELECT пользователя и UPDATE группы. Apache Ranger 2.9.0 по HTTP вернул 62 ALLOW и 130 DENY. Все 192 ответа сверяются в Go после установки снимка и после восстановления кеша. [Запросы и ответы для жадного повтора](greedy-http.json) · [Политики](greedy-policies.json)

Нижний уровень сравнивает диапазоны совпадения, полное совпадение, первую и глобальную подстановку, а также результат Apache Ranger RegEx. Всего 429 выражений и 850 входов дают 364 650 сравнений плюс 180 отдельных проверок. Дополнительно 919 вызовов `find(start)` и последовательных `find()` фиксируют диапазоны, исключения, внутреннее поле JDK `Matcher.last` и запомненные позиции. Здесь есть входы с одиночным суррогатом и старт поиска внутри суррогатной пары. Go сверяет наблюдаемое поведение поиска. [Корпус JDK/Ranger](../../../apache/requestprocessor/grapheme_empty_loops.json) · [Трасса JDK](../../../apache/requestprocessor/grapheme_empty_loop_state.tsv)

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/requestprocessor ./internal/pdprest -run '^Test(GraphemeEmptyLoop|GraphemeEmptyLoopSearchStarts|GraphemeEmptyLoopCorpus|GreenplumGraphemeEmptyLoopsHTTP)$'
```

Детерминированная пустая группа проверяется в `TestDeterministicEmptyGraphemeGroup`. Для `.{3}x|(?:){2}x|ab\b{g}` и JDK, и Go заменяют `abcde` на `<ab>cde`. [Политики, ответы HTTP и ограничение вложенных захватов](../grapheme_deterministic_empty/README.md)
