# Идентичность Java-строк по HTTP

Проверка воспроизводит `ctx.getUser() === ctx.getAction()` через RangerEmbeddedAuthorizer из Apache Ranger 2.9.0. HTTP-декодер Java сохраняет происхождение строки до преобразования Boolean и number в текст.

Из корня репозитория выполняется одна команда.

```sh
docker compose -f oracle/experiments/http-string-identity/compose.yaml run --rm --build verifier
```

Java запускает зарегистрированный REST-ресурс Tomcat/Jersey и настоящий RangerEmbeddedAuthorizer. Клиент `delegate` имеет явно настроенное право делегирования. Во время выполнения сеть контейнера отключена, HTTP работает на loopback. Ranger Admin и Greenplum для проверки не нужны.

## Контрольные запросы

Оба запроса оценивают одно условие.

```js
function same() {
    var who = ctx.getUser();
    return who === ctx.getAction();
}
same()
```

Для строковых значений JSON Java PDP возвращает DENY.

```json
{"user":{"name":"true"},"access":{"action":"true","resource":{"name":"database:identity"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
```

Для Boolean-значений Java PDP возвращает ALLOW.

```json
{"user":{"name":true},"access":{"action":true,"resource":{"name":"database:identity"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
```

Jackson получает каноническую строку Boolean из JsonToken. Два поля в последнем запросе ссылаются на один Java-объект. Две непустые строки и два number-токена с одинаковым текстом декодируются в разные объекты. Пустой String канонический. Escape-последовательность `"tr\u0075e"` остаётся String-токеном.

RegEx `s~^(.+)$~$1~` меняет Boolean-пример на DENY при прежнем тексте `true`. Успешная замена создала новый объект. При отсутствии совпадения RegEx сохраняет прежнюю ссылку. Case conversion сохраняет её, когда текст не изменился. Замена `s~^.+$~~` создаёт каноническую пустую строку и при явно пустом action даёт ALLOW. Флаги преобразования имён и email по умолчанию выключены.

Отсутствующий и null action остаются null. На этом HTTP-пути первое permission не подставляется в action. Повторные permissions и subresources продолжают обработку с текущим effective user. Следующий access в authorizeMulti начинается с исходного user.

## Эталонные результаты

Запуск сверяет 69 полных HTTP-ответов в каждом из девяти профилей и восемь проверок DTO с закреплёнными хешами. Дополнительно проверяются версии и хеши Jackson, ссылочная идентичность Boolean и результаты преобразования имён Ranger RegEx. Полные ответы записываются в `out/http-string-identity`. [Ожидания](data/expected.json) · [Проверка ответов](ReferenceResults.java) · [Преобразования RegEx](TransformStringOrigins.java)

Связанные эксперименты проверяют имена пользователей из внешних источников, повторную загрузку и восстановление из кеша. [Матрица источников](email-sources/README.md) · [Жизненный цикл UserStore](product-email/README.md)
