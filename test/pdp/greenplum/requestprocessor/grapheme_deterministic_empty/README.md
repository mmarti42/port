# Детерминированная пустая группа

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

При правиле `.{3}x|(?:){2}x|ab\b{g}` первая ветвь сдвигает внутреннюю позицию поиска JDK, затем завершается неудачей. Две успешные итерации пустой группы записывают в `Matcher.last` начало имени. Последняя ветвь находит `ab` в `abcde`, и Apache Ranger преобразует имя в `<ab>cde`. Замена `{2}` на `{0}` пропускает тело группы, и имя остаётся `abcde`.

| Запрос для `abcde` | Повтор `{2}` | Повтор `{0}` |
| --- | --- | --- |
| База `mapped` | ALLOW, политика 58651 | DENY, ID −1 |
| База `original` | DENY, ID −1 | ALLOW, политика 58652 |

Результаты совпадают для SELECT пользователя и UPDATE группы. Два профиля проверяют также `abaab`, `😀abcde` и имя с комбинируемым знаком. Apache Ranger 2.9.0 вернул по HTTP 16 ALLOW и 16 DENY. Go сравнивает каждый ответ после установки и восстановления кеша. Раньше Go возвращал ошибку `serviceConfig request processor` при установке снимка, до создания HTTP-обработчика. [Ответы для двух итераций](twice-http.json) · [Ответы для нуля итераций](skipped-http.json)

На уровне преобразования имени проверяются 21 выражение, 13 входов и три дополнительных примера. Есть необязательный, жадный, ленивый и притяжательный варианты, пустые захваты, якоря и входы с одиночным суррогатом. [Корпус JDK и Apache Ranger RegEx](../../../apache/requestprocessor/grapheme_deterministic_empty.json)

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 ./internal/requestprocessor ./internal/pdprest -run '^Test(DeterministicEmptyGraphemeGroup|DeterministicEmptyGraphemeCorpus|GreenplumDeterministicEmptyGroupHTTP)$'
```

`TestGraphemeNestedSubmatchLimits` проверяет повтор недетерминированной группы с вложенным захватом. Для `.{3}x|(?:(a?)){2}x|ab\b{g}` JDK и Go преобразуют `abcde` в `<ab/>cde`. [Эталоны для захватов и результаты авторизации](../grapheme_loop_captures/README.md)
