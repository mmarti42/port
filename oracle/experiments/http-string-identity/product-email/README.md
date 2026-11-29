# Происхождение имени после Admin и cache lookup

Перенос проверен 29 ноября 2026 года поверх коммита `dbab06101478ad5c1490bf5996c8fbb8aaa68ecd`, дерева `92ee7b6610a451ffbbd722fc587bc73f39148700`. Эталон Apache Ranger 2.9.0, JDK 17.0.21 и Jackson 2.17.2.

Штатный Admin и восстановленный JSON-кэш Admin/Embedded теперь передают доказанное происхождение имени в сравнение `ctx.getUser() === ctx.getAction()`. Результат зависит от конкретных ссылок после декодирования и dedup. Совпадения текста для этого недостаточно.

Из корня проекта выполняется одна команда.

Для строгой приёмки добавьте к `run` параметр `-e GP6_STRICT_ACCEPTANCE=1`. Проверка сопоставляет статус, тип содержимого и весь JSON. Обычный прогон распознаёт только зафиксированные поимённо расхождения и ожидаемую диагностику. Строгий прогон возвращает код 1, пока хотя бы один ответ отличается от исходного Ranger. [Имена запросов по профилям](known-differences.json)

```sh
docker compose -f oracle/experiments/http-string-identity/product-email/compose.yaml run --rm --build verifier
```

Команда заново запускает реальный Ranger HTTP и Go HTTP. Сеть контейнера отключена, источники работают на loopback. Она также выполняет Go-регрессии в сборочном контейнере. Политика использует обычные user/action, `===`, `equals` и `String(value)`. Доступ к JVM из скрипта не добавляется.

## Что изменилось

Декодер RangerUserStore сохраняет исходный порядок пользователей и ключей атрибутов. Выбранный stock reader задаётся внутренним путём загрузки. Jackson-ключ имеет доказанное interned происхождение, непустое строковое значение получает отдельную ссылку. Затем StringUtil выбирает первую встреченную ссылку по порядку outer key, inner key, inner value. Эта таблица обрабатывается до group maps.

При сохранении кэша удерживается порядок опубликованных outer и inner HashMap. При восстановлении применяется новый Jackson parse. Старые ссылки не переносятся через JSON. Это позволяет воспроизвести смену DENY на ALLOW после restore, показанную в [исследовании источников](../email-sources/README.md).

Метаданные закрыты для JSON. Произвольный клиент не может передать trusted ID или reader flag. При совпадении двух доказанных interned ссылок применяется семантика String.intern. Новое interned значение не хранится в глобальном неограниченном пуле. Обычные fresh строки сравниваются по их отдельным непрозрачным ID.

## Контрольный пример

Пользователь запроса `alias@example.test`, action задан JSON Boolean `true`. Условие сравнивает имя после email lookup с action.

```js
function same() {
    var who = ctx.getUser();
    return who === ctx.getAction();
}
same()
```

Для этого Admin-документа оба PDP дают ALLOW.

```json
{"userStoreVersion":7,"userAttrMapping":{"true":{"_emailAddress":"alias@example.test"}}}
```

При обычном включённом dedup следующий документ даёт DENY.

```json
{"userStoreVersion":8,"userAttrMapping":{"prefix":{"some":"true"},"true":{"_emailAddress":"alias@example.test"}}}
```

Имя получило ссылку на ранее посещённое значение `prefix.some`. После сохранения и перезапуска кэша порядок меняется и получается ALLOW. `equals` продолжает давать ALLOW во всех трёх состояниях. Action, заданный JSON String `"true"`, имеет отдельную ссылку и даёт DENY для `===`.

## Проверенное покрытие

| Набор | Результат |
| --- | --- |
| Прежний HTTP-корпус | 621 полное совпадение и 8 DTO corner совпадений |
| Обычный native-вход | Сохранены 102 исходные unknown-диагностики |
| 15 профилей источников | 283 полных Java/Go ответа и 32 явные opaque MultiSource диагностики из 315 |
| Admin lifecycle | 112 полных Java/Go HTTP-ответов |
| Reader/dedup модель | 36 начальных и 72 настоящих cache-наблюдения |

Lifecycle использует настоящий RangerUserStoreRefresher через HTTP Admin и штатные Go adminclient/refresher/Handler. Проверены версии v7–v12, 304, 500, повторные permissions, subresources, authorizeMulti и RegEx identity mapper. Последний способен создать новую ссылку с прежним текстом на следующем permission. Отдельно проверены held View, отказ от устаревшей публикации и restore.

Модель включает конкуренцию inner key/value, null maps, Unicode и tree buckets с коллизиями. Go пишет свой кэш и восстанавливает его с обоими значениями dedup. Сравниваются реальные Java-порядки карт и идентичности email-имён.

Свежие Java-ответы сопоставляются с [неизменяемыми fixture SHA](../../../../testdata/greenplum/requestscripts/email-origins/verification.json). Изменение всех исходов на DENY или общую диагностику не проходит проверку. Это покрытие конкретных входов, а не заявление полной совместимости Java.

## Открытая граница

Материализованный MultiSource не сообщает, откуда его retriever получил ключи и значения. Его происхождение остаётся unknown, включая native-кэш такого документа. Обычный native action также остаётся unknown без доказанной in-memory ссылки. Для сравнения содержимого используйте `equals` или `String(value)`.

Старый input-only native-кэш без признака опубликованных UserStore также сохраняет unknown. Истории его исходных ссылок недостаточно для нового доказательства. Подтверждённое восстановление относится к текущему JSON-кэшу опубликованного документа.

Проверка относится к поддержанным строковым RangerUserStore и штатным JSON-декодерам. Неподдерживаемые custom retriever и произвольные JVM-классы не добавлены. Предыдущий запрет JavaScript eval сохраняется.

Производственный путь проходит через [model/userstore_identity.go](../../../../internal/model/userstore_identity.go), [ForEnricher и CacheJSON](../../../../internal/model/userstore_string.go), [policystore/usersources.go](../../../../internal/policystore/usersources.go), [requestprocessor](../../../../internal/requestprocessor/processor.go) и ранее установленный HTTP binding. [Go lifecycle-регрессия](../../../../internal/policystore/email_lifecycle_test.go) использует те же полные Java-ответы. Журналы и runtime-артефакты появляются в `out/email-product`.
