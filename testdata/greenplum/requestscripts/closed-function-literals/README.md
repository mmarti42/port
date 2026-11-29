# Литеральный конструктор Function в политиках Greenplum

Ranger 2.9.0 проверяет 38 условий на трёх запросах. Значение `context.additionalInfo.left` равно `alice`, равно `other` или отсутствует. Java PDP выдал 84 ALLOW и 30 DENY. Go воспроизводит статус, тип содержимого и весь JSON публичного ответа, включая идентификатор политики. [Условия и входы](inputs.json) · [Проверочные решения](witnesses.json) · [Ответы Java](http.json.gz)

Goja компилирует тело при установке снимка. Поддерживаются немедленные вызовы `Function('x', 'return x === 2')(2)` и `(new Function('return true'))()`. Каждый исходный параметр и тело задаются строковым литералом. Проверка допускает скалярные выражения, возврат значения и проверенные операции `typeof`. Фактические аргументы вычисляются в PDP слева направо. Отдельное окружение тела видит свои параметры и стандартные объекты. Значения Ranger можно передавать после явного преобразования в скаляр, например `String(ctx.getUser())`.

Пример с подменённым конструктором возвращает DENY, хотя строка содержит `return true`. Если параметр `Function` содержит обычную функцию, PDP вызывает именно её. [Условия shadow-deny и shadow-allow](inputs.json)

В отдельном наборе совпали все 26 политик. Ещё 37 полных HTTP-ответов проверяют идентичность созданных функций, чтение `length`, повторные вызовы и перехват ошибки синтаксиса. Динамический исходный текст отклоняется при установке. Для политики с обращением к встроенному `eval` в распознанном литеральном теле PDP выдаёт DENY с причиной `JavaScript eval is disabled`. [Исторические условия](../function-literals.json) · [Поддерживаемые формы хранения и вызова](../closed-function-values/README.md)

Для проверки Go запустите `docker compose run --rm dev go test ./internal/pdprest -run TestClosedFunctionLiteralsHTTP -count=1`. Профиль `docker compose --profile verification run --rm --build parity` пересчитывает ответы реального Java PDP. Строгий прогон 26 исторических политик включается командой `docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test ./internal/policystore -run '^TestGreenplumFunctionLiterals$' -count=1`.
