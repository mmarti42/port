# Идентичность Java-строк по HTTP

Эксперимент воспроизводит открытую границу `ctx.getUser() === ctx.getAction()`. Проверено 28 ноября 2026 года на исходном срезе `b6d41925f2f23d7727633a284ee8f4307f32799b`, Apache Ranger 2.9.0, JDK 17 и Jackson 2.17.2. Production-код не меняется. Go сохраняет диагностику, когда происхождение двух Java-объектов неизвестно.

Из корня репозитория выполняется одна команда.

```sh
docker compose -f oracle/experiments/http-string-identity/compose.yaml run --rm --build verifier
```

Сборка использует закреплённые образы и зависимости проекта. Во время выполнения сеть контейнера отключена, HTTP работает на loopback. Java запускает настоящий `RangerEmbeddedAuthorizer` через зарегистрированный REST-ресурс Tomcat/Jersey. Go запускает настоящий `pdprest.Handler` с теми же политиками и запросами. Клиент `delegate` явно настроен для делегирования. Веб-панель Ranger и Greenplum для этой проверки не нужны.

Общие 69 входов повторяются в девяти конфигурациях. В них есть короткие и пустые строки, JSON Boolean и number, `\u`-escape, отсутствующий и null action, несколько permissions, subresources и authorizeMulti. Отдельно проверяются регистр имени, RegEx с совпадением и без него, пустая замена и имя из UserStore по email.

## Два контрольных результата

Оба запроса оценивают одно условие. Локальная переменная внутри функции сохраняет Java-объект строки.

```js
function same() {
    var who = ctx.getUser();
    return who === ctx.getAction();
}
same()
```

Для строковых значений в JSON настоящий Ranger возвращает DENY.

```json
{"user":{"name":"true"},"access":{"action":"true","resource":{"name":"database:identity"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
```

Для Boolean-значений тот же Ranger возвращает ALLOW.

```json
{"user":{"name":true},"access":{"action":true,"resource":{"name":"database:identity"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
```

Jackson приводит Boolean к канонической строке токена. В этом примере два поля ссылаются на один объект Java. Смешанные Boolean/String и два JSON number `1` дают DENY. Операции `equals` и `String(value)` сравнивают текст и дают ALLOW для одинаковых значений этих проверенных запросов.

RegEx `s~^(.+)$~$1~` превращает Boolean-пример в DENY при прежнем тексте имени `true`. Замена `s~^.+$~~` создаёт пустое имя. При явно пустом action получается ALLOW. По изменению текста определить ссылочную идентичность нельзя. Отсутствующий и null action остаются null, подстановка первого permission в action в этом HTTP-пути не выполняется.

## Закреплённый результат

| Конфигурация | Полный JSON совпал | Диагностика идентичности Go |
| --- | ---: | ---: |
| default | 55 | 14 |
| name-on-none | 55 | 14 |
| lower | 54 | 15 |
| upper | 66 | 3 |
| regex-nomatch | 55 | 14 |
| regex-identity | 55 | 14 |
| regex-empty | 68 | 1 |
| regex-literal | 58 | 11 |
| email-store | 53 | 16 |
| Всего | 519 | 102 |

Это 621 HTTP-наблюдение. В Java 567 запросов получили HTTP 200, ещё 54 с пустым или пробельным исходным user получили HTTP 400. Для 102 различий Go вернул HTTP 500, а обычный нативный вызов подтвердил причину `independent Java strings have indistinguishable reference identities`. Других расхождений в этом корпусе нет. Числа не означают полное покрытие строковых условий.

[expected.json](data/expected.json) содержит SHA входов, версии и SHA загруженных Jackson JAR, canonical SHA полных ответов каждого профиля и обязательные количества 519/102. Порядок ключей JSON и служебные метрики не входят в digest. Изменение решения, политики, статуса или прочих публичных JSON-полей ломает проверку. Деградация в общую диагностику также не проходит.

Полные ответы, отпечатки декодера, внутренние причины Go и журналы Java сохраняются в `out/http-string-identity` и не входят в Git. Проверка канонизации Boolean выполняется настоящим `StringDeserializer` на UTF-8 input. Версии JAR совпадают с [закреплёнными зависимостями PDP](../../pdp/jars.sha256).

## Почему диагностика сохранена

Текущий HTTP binding приводит исходные Boolean и String к строковым значениям и теряет вид JSON-токена. Затем case/RegEx/email-преобразования могут сохранить либо заменить Java-объект, даже при одинаковом тексте. Для точной поддержки нужен отдельный контракт происхождения от декодера через обработку имени и повторные проверки прав. HTTP-флаг сам по себе этого не определяет.

Обычный Java caller также может передать один общий `String` двум полям либо два `new String(value)`. Эти варианты уже закреплены в [нативной и HTTP-проверке ссылок](../../../testdata/greenplum/requestscripts/string-identities/README.md). Общая неопределённость native-вызова сохраняется. Новые флаги доверия и доступ к JVM в скриптах не добавлены.
