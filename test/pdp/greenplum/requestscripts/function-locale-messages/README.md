# Локализованное сообщение об ошибке в условии политики

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

Для воспроизведения на Go передайте локаль исходной JVM параметром `-rhino-locale` в `ranger-pdp` или `check-access`. Значение по умолчанию `en-US` измерено в закреплённом образе Temurin 17 без флагов локали. Выбор относится к запущенному PDP. После восстановления одного и того же кеша с настройкой `fr-FR` политика, проверяющая английскую строку `syntax error`, выдаёт DENY. [Параметры запуска](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/docs/users/operations.md)

Go поддерживает сравнения `e.message` со строковым литералом, когда удалось установить ключ ресурса Rhino. В проверенном классе ошибка находится в начале тела после необязательных пустых инструкций. Закрывающая скобка прямо после `return` в одной строке даёт `msg.no.semi.stmt`. Разделитель строки или точка с запятой после `return`, а также отдельная закрывающая скобка в начале инструкции дают `msg.syntax`. Дополнительно проверяются грамматика оставшегося тела и расположение ошибки. Чтение неизвестного текста или модификация исключения отклоняются при установке снимка. [21 форма в трёх локалях](forms.json) · [Классификация сообщения](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/scriptcheck/function_syntax_message.go)

Для воспроизведения HTTP-сравнения и перезапуска из кеша выполните `docker compose run --rm dev go test -count=1 ./internal/pdprest ./internal/policystore -run TestFunctionMessageLocale`. Формы разделителей, совпадение строк и выбор ресурсов для 17 тегов проверяет `docker compose run --rm dev go test -count=1 ./internal/rhino ./internal/policyevaluator -run 'MessageLocalesAgainstRhino|RhinoSyntaxMessageForms'`. Java повторяет измерения в профиле Compose `verification`.

Один снимок содержит девять политик, сравнивающих `e.message` с точной строкой, и два постоянных контроля. Три тела функции дают ошибку при её создании. Для `return )` английский текст равен `missing ; before statement`. Для `return ; )` и `return\n)` английский текст равен `syntax error`, а номер строки равен 1 и 2 соответственно. Французский и китайский варианты взяты из Rhino 1.9.1, которую загружает Apache Ranger 2.9.0. [Сообщения и языковые теги](messages.json)

| JVM | Разрешающие сравнения `e.message` | Ответы на 11 запросов |
| --- | --- | --- |
| en-US | Английская строка каждого из трёх тел | 4 ALLOW, 7 DENY |
| fr-FR | Французская строка каждого из трёх тел | 4 ALLOW, 7 DENY |
| zh-CN | Китайская строка каждого из трёх тел | 4 ALLOW, 7 DENY |

Четвёртое разрешение даёт контрольная политика `true`. После завершения первого авторизатора новый экземпляр восстанавливает политики с диска. Источник уже отвечает HTTP 304. В каждой фазе сверяются статус, Content-Type и полный JSON, включая ID политики, версию и ответ на SELECT. Для всех трёх JVM записан один и тот же снимок с SHA-256 `8f3588ffc2217a7042080f05fc0f8f3babb68a101176128bc65eed3a4fd6b069`. [Снимок](policies.json) · [en-US](http.en-US.json.gz) · [fr-FR](http.fr-FR.json.gz) · [zh-CN](http.zh-CN.json.gz)

Для 17 тегов проверяются `Locale.getDefault()`, `Context.getCurrentContext().getLocale()` внутри движка, язык фактически выбранного ResourceBundle и два последовательных вызова через `ScriptEngineUtil.createScriptEngine(null)`. Например, `zh-Hans` использует китайский ресурс, а `zh-Hans-SG` при этих библиотеках выбирает корневой ресурс с английским сообщением. Обе проверки входят в команду `docker compose --profile verification run --rm --build parity`. [Исходный проверяющий код](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/pdp/wire/FunctionLocaleMessages.java)
