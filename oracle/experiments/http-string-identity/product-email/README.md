# Происхождение имени в Admin, MultiSource и кеше

Набор проверяет HTTP-ответы RangerEmbeddedAuthorizer при загрузке, обновлении и восстановлении UserStore. Отдельные пробы сверяют порядок пользователей в файлах и ролях, Java-представление email и поведение источников при разных значениях `dedup.strings`. В эталоне используется Apache Ranger 2.9.0.

```sh
docker compose -f oracle/experiments/http-string-identity/product-email/compose.yaml run --rm --build verifier
```

Команда запускает Java HTTP на loopback, проверяет базовые профили, 315 ответов для источников UserStore, модель чтения email и 112 ответов при обновлении снимков. Фикстуры содержат полные тела ответов. Результаты записываются в `out/email-product`. [Профили источников](../email-sources/expected.json) · [Фикстуры жизненного цикла](../../../../testdata/greenplum/requestscripts/email-origins/) · [Точки входа](run.sh)

## Контрольный пример

Пользователь запроса `alias@example.test`, action задан JSON Boolean `true`. Условие сравнивает имя после email lookup с action.

```js
function same() {
    var who = ctx.getUser();
    return who === ctx.getAction();
}
same()
```

Для этого Admin-документа Java PDP возвращает ALLOW.

```json
{"userStoreVersion":7,"userAttrMapping":{"true":{"_emailAddress":"alias@example.test"}}}
```

При обычном включённом dedup следующий документ даёт DENY.

```json
{"userStoreVersion":8,"userAttrMapping":{"prefix":{"some":"true"},"true":{"_emailAddress":"alias@example.test"}}}
```

Имя получило ссылку на ранее посещённое значение `prefix.some`. После сохранения и перезапуска кэша порядок меняется и получается ALLOW. `equals` продолжает давать ALLOW во всех трёх состояниях. Action, заданный JSON String `"true"`, имеет отдельную ссылку и даёт DENY для `===`.
