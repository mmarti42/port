# Идентичность Java-строк по HTTP

Проверка воспроизводит `ctx.getUser() === ctx.getAction()` через настоящий RangerEmbeddedAuthorizer и нативный PDP. Проверено 28 ноября 2026 года поверх исходного коммита `cd5e9ce59547125248122718fb3148aabf82bd78`, дерева `e0363aa372c8f4ba2533ca35649f8eb97e0f89bd`, Apache Ranger 2.9.0, JDK 17.0.21 и Jackson 2.17.2. HTTP-декодер PDP сохраняет происхождение строки до преобразования Boolean и number в текст.

Из корня репозитория выполняется одна команда.

```sh
docker compose -f oracle/experiments/http-string-identity/compose.yaml run --rm --build verifier
```

Java запускает зарегистрированный REST-ресурс Tomcat/Jersey и настоящий RangerEmbeddedAuthorizer. Go запускает `pdprest.Handler` с теми же политиками и запросами. Клиент `delegate` имеет явно настроенное право делегирования. Во время выполнения сеть контейнера отключена, HTTP работает на loopback. Ranger Admin и Greenplum для проверки не нужны.

## Контрольные запросы

Оба запроса оценивают одно условие.

```js
function same() {
    var who = ctx.getUser();
    return who === ctx.getAction();
}
same()
```

Для строковых значений JSON оба PDP возвращают DENY.

```json
{"user":{"name":"true"},"access":{"action":"true","resource":{"name":"database:identity"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
```

Для Boolean-значений оба возвращают ALLOW.

```json
{"user":{"name":true},"access":{"action":true,"resource":{"name":"database:identity"},"permissions":["select"]},"context":{"serviceName":"gpdb_dev"}}
```

Jackson получает каноническую строку Boolean из JsonToken. Два поля в последнем запросе ссылаются на один Java-объект. Две непустые строки и два number-токена с одинаковым текстом декодируются в разные объекты. Пустой String канонический. Escape-последовательность `"tr\u0075e"` остаётся String-токеном.

RegEx `s~^(.+)$~$1~` меняет Boolean-пример на DENY при прежнем тексте `true`. Успешная замена создала новый объект. При отсутствии совпадения RegEx сохраняет прежнюю ссылку. Case conversion сохраняет её, когда текст не изменился. Замена `s~^.+$~~` создаёт каноническую пустую строку и при явно пустом action даёт ALLOW. Флаги преобразования имён и email по умолчанию выключены.

Отсутствующий и null action остаются null. На этом HTTP-пути первое permission не подставляется в action. Повторные permissions и subresources продолжают обработку с текущим effective user. Следующий access в authorizeMulti начинается с исходного user.

## Закреплённый результат

Общие 69 входов повторяются в девяти конфигурациях.

| Конфигурация | Полный HTTP JSON совпал | Native unknown controls |
| --- | ---: | ---: |
| default | 69 | 14 |
| name-on-none | 69 | 14 |
| lower | 69 | 15 |
| upper | 69 | 3 |
| regex-nomatch | 69 | 14 |
| regex-identity | 69 | 14 |
| regex-empty | 69 | 1 |
| regex-literal | 69 | 11 |
| email-store | 69 | 16 |
| Всего | 621 | 102 |

В Java и Go 567 запросов получили HTTP 200, ещё 54 с пустым или пробельным исходным user получили HTTP 400. Совпадают статусы и все публичные JSON-поля. Дополнительные восемь полных ответов проверяют игнорируемые поля access/accesses и отсутствие пользователя. Authorize берёт только access, authorizeMulti берёт только accesses. При omitted/null/пустом user возвращается HTTP 400 missing user info. Аутентифицированный principal не подставляется в user.

Обычный native replay не получает метаданные декодера. Он подтверждает 102 диагностики `independent Java strings have indistinguishable reference identities`.

Исторический [протокол b6d4192](data/baseline-b6d4192.json) хранит прежний результат 519 совпадений и 102 HTTP-диагностики. Действующий [expected.json](data/expected.json) требует 621 совпадение, ноль HTTP-диагностик и те же 102 native-контроля. Он закрепляет SHA входов и полных ответов, версии и SHA загруженных Jackson JAR. Порядок JSON-ключей и служебные метрики не входят в digest. Общее превращение ответов в диагностику не проходит проверку.

[TransformStringOrigins](TransformStringOrigins.java) дополнительно выполняет оригинальный Ranger RegEx. Его 315056 исходных наблюдений различают 271428 сохранённых и 43628 новых ссылок. Ещё 300 входов проверяют UTF-16, zero-width, canonical equivalence, grapheme, пустые и ошибочные замены. [Go-регрессия](../../../internal/requestprocessor/string_identity_test.go) сопоставляет и символы, и ссылочную идентичность. Замена с прежним текстом не выводится из сравнения содержимого.

Полные ответы и журналы сохраняются в `out/http-string-identity`. Они не входят в Git. Канонизация Boolean проверяется настоящим StringDeserializer на UTF-8 input. Версии JAR закреплены в [PDP dependencies](../../pdp/jars.sha256).

## Производственный путь и границы

[HTTP binding](../../../internal/pdprest/string_identity.go) фиксирует тип токена перед normalizeWire. [Authz](../../../internal/authz/string_identity.go) передаёт непрозрачные in-memory идентификаторы в запрос. [Request processor](../../../internal/requestprocessor/string_identity.go) сохраняет либо заменяет их при case, RegEx и email. [PreparedAccess.Next](../../../internal/policystore/prepared_access.go) переносит effective user между permissions. [JS runtime](../../../internal/policyevaluator/script.go) использует эти данные только при сравнении двух Java-строк. Поля закрыты для JSON и не сериализуются.

Для email→name поддержаны Gson EmbeddedResourcePolicySource, штатный Admin и JSON-кэш этих источников. Порт учитывает canonical key, отдельные строковые значения, порядок внешней и внутренней карты, первую ссылку при dedup и новый Jackson parse при restore. Материализованный MultiSource и его native-кэш сохраняют unknown без метаданных исходного transport. Ранее закреплённый View сохраняет своё поколение. [Производственная проверка Admin/cache](product-email/README.md).

Отдельная [карта email-источников](email-sources/README.md) воспроизводит 315 настоящих HTTP-ответов и 16 наблюдений Java-ссылок. В ней видны изменения после дедупликации и cache reload. Исходный срез исследования сохранял unknown. Производственный перенос Admin/cache описан отдельно.

Обычный Java caller может передать двум полям один общий String либо два new String(value). Нативный Go-вход без доказанного происхождения сохраняет эту неопределённость. Другие независимые поля и произвольные строки из контекста в этот перенос не входят. Для сравнения содержимого используйте equals или String(value). Точное покрытие этих запросов не означает полную совместимость строковых условий. JVM и произвольные Java-классы не добавлены. Запрет встроенного JavaScript eval сохраняется.
