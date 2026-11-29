# Корректность UTF-16 в условиях Greenplum

Политика `valid` возвращает ALLOW, если `String(ctx.getAction()).isWellFormed()` истинно. Для символа 😀 это корректная пара UTF-16. Для строки, содержащей только первую половину пары (`"\ud83d"`), Ranger возвращает DENY. Метод `toWellFormed()` заменяет каждую непарную единицу символом U+FFFD. Условие может сравнить исправленный текст с именем пользователя. Исходное значение действия в запросе сохраняется. [Политики](policies.json)

В 107 публичных запросах Ranger 2.9.0 вернул 79 ALLOW и 28 DENY. Сверены статус, тип содержимого, весь JSON с ID и версией политики, а также повторное выполнение после восстановления кеша Go. Отдельные условия используют `ctx.getAction()`, `REQ.action`, вычисленное имя метода, объекты с пользовательским преобразованием в строку, числа и перехваченные ошибки. Набор различает одиночные суррогаты, правильные пары и переданный пользователем символ U+FFFD. [Запросы и ожидаемые ответы](http.json)

```sh
docker compose run --rm dev go test -count=1 ./internal/pdprest ./internal/authz -run 'TestGreenplumWellFormedStrings|TestActionJSONRoundTrip'
docker compose --profile verification run --rm --build parity
```
