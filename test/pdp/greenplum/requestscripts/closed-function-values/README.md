# Хранение статических функций в условиях Greenplum

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

В 37 запросах к оригинальному Ranger 2.9.0 получено 24 ALLOW и 13 DENY. Go проверяет статус, тип содержимого и полный JSON каждого ответа. Каждое условие имеет собственную политику и базу. Все условия в этом наборе используют только локальные значения. [Условия](inputs.json) · [Контрольные решения](witnesses.json) · [Полные ответы Java](http.json.gz)

| Что проверяется | Выражение | Результат Java и Go |
|---|---|---|
| Новая функция при каждом вызове | `function f(){return Function('return true')}; f()!==f()` | ALLOW |
| Ссылка сохраняется в переменной | `var f=Function('return true'); f===f` | ALLOW |
| Число формальных параметров | `Function('x','y','return x+y').length===2` | ALLOW |
| Два вызова сохранённой функции | `var f=Function('x','return x+1'); f(1)===2 && f(5)===6` | ALLOW |
| Имя синтаксической ошибки при создании | `try{Function('return )');false}catch(e){e.name==='SyntaxError'}` | ALLOW |

Go допускает сохранение, когда по всему скрипту можно проверить использование ссылки. Объявления `var`, `let` и `const` могут содержать статическую функцию или её псевдоним. Функция без параметров может вернуть такую ссылку. Допускаются строгие сравнения, чтение `length` и обычные вызовы со скалярами. Сравнение двух независимых экземпляров даёт false, даже если исходный текст совпадает. Значение остаётся внутри одного условия. Для выражений ресурсов с общим окружением между фрагментами доступен немедленный вызов статической функции. [Реализация проверки использования](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/scriptcheck/closed_value.go)

Для ошибочного тела поддержан класс лишних разделителей в скалярном выражении. Обработчик может проверять имя ошибки и тип её сообщения. Обращение к встроенному `eval` в доказуемом до выполнения теле даёт продуктовый DENY с причиной `JavaScript eval is disabled`. [Класс ошибок и примеры](../static-function-sources/README.md)

Отдельно проверены 12 политик, которые Go отклонял при первом измерении. Оригинальный Ranger выдал 10 ALLOW и 2 DENY. Строгий `TestGreenplumFunctionValueFrontier` теперь подтверждает все 12 решений. [Точные входы](outside-profile.json) · [Функции как объекты](../closed-function-objects/README.md) · [Объектные результаты](../closed-function-object-results/README.md) · [Статические источники и текущие ограничения](../static-function-sources/README.md)

Команда `docker compose run --rm dev go test ./internal/pdprest -run TestClosedFunctionValuesHTTP -count=1` проверяет все 37 ответов. Для пересчёта оригинальных ответов Java запустите `docker compose --profile verification run --rm --build parity`. Команда `docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test ./internal/policystore -run '^TestGreenplumFunctionLiterals$' -count=1` проверяет 26 исходных политик.
