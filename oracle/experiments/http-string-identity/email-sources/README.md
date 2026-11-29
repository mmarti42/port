# Email lookup и идентичность строки

Это исследование дополняет [проверку происхождения HTTP-строк](../README.md). Production-код не меняется. В исходном срезе этого исследования имя из Admin, MultiSource и восстановленного кэша сохраняло unknown и диагностику `===` при равном тексте. Последующий [производственный перенос Admin/cache](../product-email/README.md) использует доказанные метаданные декодера. Материализованный MultiSource сохраняет unknown.

Проверено 28 ноября 2026 года на Apache Ranger 2.9.0, JDK 17.0.21 и Jackson 2.17.2. База исследования `cd5e9ce` с замороженным патчем HTTP provenance. Полные SHA указаны в [expected.json](expected.json).

Из корня проекта выполняется одна команда.

```sh
docker compose -f oracle/experiments/http-string-identity/email-sources/compose.yaml run --rm --build verifier
```

Команда проверяет 315 полных ответов настоящего Ranger HTTP в 15 профилях и 16 наблюдений самих Java-ссылок. Используются оригинальные RangerAdminRESTClient, MultiSource retriever, Gson и Jackson. Loopback-сервер отдаёт фиксированные документы и ответы 304/503. Решения вычисляет настоящий RangerEmbeddedAuthorizer через зарегистрированный Tomcat/Jersey resource. Сеть контейнера отключена. Во всех условиях используются только обычные user/action, `===`, `equals` и `String(value)`. Доступ к JVM из скрипта не добавляется.

## Два исхода при одном тексте

В этой политике локальная переменная сохраняет объект Java String.

```js
function same() {
    var who = ctx.getUser();
    return who === ctx.getAction();
}
same()
```

Пользователь запроса `alias@example.test`, action задан JSON Boolean `true`. В UserStore email связан с именем `true`.

```json
{"userStoreVersion":7,"userAttrMapping":{"true":{"_emailAddress":"alias@example.test"}}}
```

Admin с таким входом даёт ALLOW. Embedded/Gson даёт DENY. В обоих случаях `ctx.getUser().equals(ctx.getAction())` даёт ALLOW. У admin-ключа и Boolean action проверена общая каноническая строка. У Gson-ключа другая ссылка.

При включённом `dedup.strings` следующий Admin-документ даёт DENY.

```json
{"userStoreVersion":7,"userAttrMapping":{"prefix":{"some":"true"},"true":{"_emailAddress":"alias@example.test"}}}
```

Здесь дедупликация сначала встречает строковое значение атрибута `some`. Затем имя пользователя получает ссылку на это значение. При выключенном `ranger.authz.service.gpdb_dev.dedup.strings` получается ALLOW. Определять Java-ссылку только по имени источника или совпадению текста нельзя.

## Наблюдения по источникам

В таблице показан именно запрос с email `alias@example.test` и action Boolean `true`.

| Вход и стадия | `===` | `equals` |
| --- | --- | --- |
| Embedded/Gson, исходный документ | DENY | ALLOW |
| Admin, исходный документ | ALLOW | ALLOW |
| Admin, предшествующий атрибут `prefix.some`, dedup=true | DENY | ALLOW |
| Тот же вход Admin, dedup=false | ALLOW | ALLOW |
| Кэш после Embedded/Gson, перезапуск с null packet | ALLOW | ALLOW |
| Кэш после Admin с `prefix.some`, перезапуск при 304 | ALLOW | ALLOW |
| MultiSource GetFromDataFile, Properties | DENY | ALLOW |
| MultiSource GetFromURL, исходный документ | ALLOW | ALLOW |
| GetFromURL с предшествующим `aaa.some`, dedup=true | DENY | ALLOW |
| Тот же вход GetFromURL, dedup=false | ALLOW | ALLOW |
| GetFromURL после seed и HTTP 503, загрузка кэша | ALLOW | ALLOW |
| MultiSource role, имя участника получено через Admin JSON | DENY | ALLOW |

Это отдельные измерения при зафиксированных входах. Например, в cache-профиле после Admin с `prefix.some` опубликованный HashMap записал ключ `true` перед `prefix`. После Jackson reload дедупликация оставила канонический ключ. Поэтому результат отличается от исходной загрузки.

Ещё один профиль удаляет Properties-файл после seed. Штатный retriever публикует пустой пользовательский документ. Получилось DENY и для `===`, и для `equals`. Это потеря email-назначения с переходом к локальной части email. Этот профиль не подтверждает загрузку прежнего кэша.

Для action, заданного JSON String `"true"`, в этих профилях `===` даёт DENY. Такой action имеет отдельную ссылку. Есть дополнительные входы для `false`, number `1`, строкового `"1"` и email без назначения. Их полные ответы входят в обязательный digest.

## Причина и дальнейший порт

RangerUserStoreUtil возвращает сам ключ пользовательской карты. RangerAdminRESTClient читает документ через JsonUtilsV2, GetFromURL через JsonUtils. У исследованных Jackson-декодеров ключи канонизированы, значения строк имеют отдельные ссылки. GetFromDataFile получает ключи Properties. Дедупликация использует общий локальный StringUtil string table и может заменить имя ссылкой на ранее посещённый ключ или значение другого атрибута. Источники MultiSource объединяют карты и сохраняют ключ первого добавления. Кэш снова сериализует и декодирует эти данные.

Для достоверного переноса потребуется сохранять происхождение каждого ключа и строкового значения, порядок обхода и правила dedup, выбор ключа при merge и новый этап декодирования кэша. Понадобятся фактические метаданные каждого MultiSource transport. Один материализованный JSON не сообщает, какие ссылки были у исходного retriever. По исследованию нельзя вводить общий флаг «Admin значит одна ссылка» или «MultiSource значит другая ссылка».

Исходные Java-точки для следующего переноса находятся в RangerUserStoreUtil.buildUserEmailToNameMap, RangerUserStore.dedupStrings, StringUtil.dedupStringsMapOfMap и dedupString, RangerUserStoreRefresher.loadFromCache, GetFromURL.toUserAttributes и RangerMultiSourceUserStoreRetriever.mergeUserAttributes. Поиск закреплённых исходников описан в [агентской проверке](../../../../docs/agents/verification.md).

В Go порядок пользовательских карт уже учитывает [model/userstore_string.go](../../../../internal/model/userstore_string.go). Материализацию внешних источников делает [userstoreretriever](../../../../internal/userstoreretriever/retriever.go), публикацию и восстановление документов делает [policystore/usersources.go](../../../../internal/policystore/usersources.go). Эти пути пока не передают полный контракт объектного происхождения. Это исследование их не меняет.

[EmailSourceProfiles](EmailSourceProfiles.java) задаёт входы и настоящий источник. [HTTP adapter](EmailSourceHttpOracle.java) добавляет к существующему harness конфигурацию и seed/restart. [EmailDecoderOrigins](EmailDecoderOrigins.java) проверяет ключи, значения, dedup и реальные файлы кэша. Никакие ответы политики не подменяются. Исходные варианты, количества, SHA декодеров и canonical hashes ответов закреплены в [expected.json](expected.json) и [inputs.sha256](inputs.sha256). Изменение всех исходов на DENY также ломает проверку.

Журналы, вызовы loopback-источников, полные ответы и сохранённые cache-файлы появляются в `out/email-string-origins`. Они не входят в Git. Совпадение этого корпуса не означает полное покрытие ссылочной идентичности Java.
