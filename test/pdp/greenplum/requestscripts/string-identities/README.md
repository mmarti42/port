# Ссылки на Java-строки в условии

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

Исходный Go PDP соответствует дереву `3fc5adad84bd706e0a989d5a7f0188aaf5a5311f`. Проверка выполнена 28 ноября 2026 года через настоящий Apache Ranger 2.9.0 и Rhino 1.9.1 на JDK 17.

Одинаковый текст у двух полей запроса допускает разные результаты `===`. В Java-пробе запрос читается из JSON, затем повторяется с общим объектом `String` и с `new String(value)` для каждого поля. Для `ctx.getUser() === ctx.getAction()` первое и третье построение дают DENY. Общая ссылка даёт ALLOW.

Go сравнивается с Java для каждого из трёх способов построения. На 32 политиках совпали все 96 полных native-ответов. Отдельно проверяются 32 ответа HTTP и контракт обычного `authz.Authorize(Request)`, где для восьми сравнений исходных строковых значений недостаточно для определения ссылок.

| Способ построения | `user` и `action` | Сценарий JSR-223, политика 2049 версии 2 |
| --- | --- | --- |
| Jackson `readValue(bytes)`, Go `DecodeNativeRequest(raw)` | Два объекта с текстом `alice` | DENY, ID −1 |
| Присваивание имени пользователя полю action | Один объект | ALLOW, ID 2049, версия 2 |
| Два явных `new String("alice")` | Два отдельных объекта | DENY, ID −1 |

```go
request, err := authz.DecodeNativeRequest(raw)
if err != nil {
    return err
}
shared := request.WithStrings(authz.NativeStrings{Action: request.UserName()})
result, err := shared.Authorize(store.View(), "gpdb_dev")
```

`WithStrings` создаёт отдельный запрос. У `authz.NewNativeString("alice")` каждый вызов создаёт новую ссылку, в том числе для пустой строки. `NativeStrings.AdditionalInfo` позволяет присвоить те же объекты строковым атрибутам контекста. Для вручную созданного Go DTO доступен `AuthorizeWithStrings(view, service, dto, fields)`. Присваивания действуют на один вызов. При сериализации передаётся текст, следующее чтение JSON создаёт ссылки заново. [Реализация](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/authz/native.go) · [Проверки владения данными](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/authz/native_test.go)

Повторное чтение одного строкового поля сохраняет ссылку. Условие ниже разрешает запрос при проверенных входах.

```js
ctx.getUser() === ctx.getUser()
```

Та же проверка выполнена для action, clientType, requestData и строкового значения `getRequestContextAttribute('left')`. Java возвращает сам объект строки из контекста через `String.toString()`. Go сохраняет его для этого ключа внутри текущего исполнения. При повторном чтении Integer `17` оба движка выносят DENY, при чтении Boolean `true` оба выносят ALLOW. [108 запросов с типизированными значениями](../context-attribute-values/README.md)

Для сравнения текста подходят следующие выражения.

```js
ctx.getUser().equals(ctx.getAction())
String(ctx.getUser()) === String(ctx.getAction())
```

В матрице есть также глобальные JSR-223 bindings, локальные переменные, `==`, `!==`, массивы, JS-объекты, пользовательские `valueOf` и `equals`. Все 32 исходные политики устанавливаются в Go как по отдельности, так и одним снимком. На базе `8b0aa3c` повторный запуск Tomcat/Jersey с Ranger воспроизвёл сохранённый файл HTTP-ответов побайтно. Go сверяет статус, тип содержимого и полный JSON каждого запроса при отдельной установке политики и в двух фазах для общего снимка. В обеих фазах, сразу после установки и после восстановления кеша, совпали 32 из 32 ответов.

| Проверка | Результат |
| --- | --- |
| Настоящий Java authorizer | 96 полных ответов, 32 условия в трёх вариантах создания строк |
| Настоящий Ranger HTTP | 32 полных ответа, все HTTP 200 |
| Go с локальными массивами и объектами | Native 21 совпадение, 3 диагностики установки и 8 выполнения. HTTP 29 совпадений и 3 диагностики установки. [Ещё 144 HTTP-ответа для 12 политик](../retained-string-slots/README.md) |
| Go с поддержкой Java `String.equals(Object)` | Native 22 совпадения, 2 диагностики установки и 8 выполнения. HTTP 30 совпадений и 2 диагностики установки. [2 176 HTTP-ответов для 136 политик](../host-string-equals/README.md) |
| Go с локальным `ctx` и собственным JS-методом `equals` | Native 24 совпадения и 8 диагностик выполнения. HTTP 32 совпадения. [72 HTTP-ответа для 18 политик](../local-js-methods/README.md) |
| Go после переноса сравнений между полями | Native 19 совпадений, 7 диагностик установки и 6 выполнения. HTTP 25 совпадений и 7 диагностик установки. [Дополнительные 122 запроса](../cross-field-identity/README.md) |
| Go после переноса повторного чтения `additionalInfo` | Native 17 совпадений, 12 диагностик установки и 3 выполнения. HTTP 20 совпадений и 12 диагностик установки. |
| Go с первоначальным переносом происхождения HTTP | Native 15 совпадений, 12 диагностик установки и 5 выполнения. HTTP 18 совпадений, 12 диагностик установки и 2 выполнения. |
| Предыдущая поддержка повторных чтений | 15 совпавших полных native/HTTP пар, 14 диагностик установки, 3 диагностики запроса |
| Go на исходном дереве | 8 совпавших ответов, 23 диагностики установки, 1 диагностика запроса |

Повторение проверяется стандартными командами из корня проекта.

```sh
docker compose run --rm dev go test ./internal/policystore -run TestJavaStringReferenceIdentity -count=1 -v
docker compose --profile verification run --rm --build parity
```

[Java helper](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/condition/StringsIdentityOracle.java) запускает метод `repeatedAndIndependentStringReferences`. [HTTP manifest](http.json) вызывает зарегистрированный REST-ресурс через Tomcat и Jersey. Клиент `delegate` имеет явно настроенное право делегирования, необходимое для входного набора групп.

[Go-тест](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/internal/policystore/string_identity_test.go) сравнивает полные JSON-ответы для поддерживаемых случаев и проверяет точную границу диагностики остальных. В нём закреплены количества совпадений и неподдержанных форм. [Протокол и SHA-256](verification.json) сохраняют исходное дерево и хеши политик, запросов и ответов.

Для user/action в HTTP поддержано происхождение из Jackson и преобразований имени. Дополнительные 621 запроса и обычные native-контроли воспроизводит [проверка HTTP](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/experiments/http-string-identity/README.md). Для остальных независимых Java-полей сохраняется прежняя диагностика. Возможность совместного объекта в Java API сохраняет эту границу открытой. Доступ к JVM и произвольным Java-классам не добавлен. Запрет встроенного JavaScript eval остаётся действующим.
