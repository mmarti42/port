# Один снимок ролей у Embedded и Ranger Admin

В [контрольном снимке](role-reader-pair.json) роль `members5` назначена пользователю `BB`. Роль `_emailAddress.shared@lab.test` включает `members5` и назначена также пользователю `Aa`. У обоих получается один адрес. При преобразовании email Ranger оставляет последнего пользователя в обходе карты. У `Aa` и `BB` совпадает хеш имени, так что порядок обхода здесь влияет на решение SELECT.

| Источник и момент проверки | База, где разрешён SELECT для `shared@lab.test` |
| --- | --- |
| EmbeddedResourcePolicySource, первая загрузка | `BBdb` |
| EmbeddedResourcePolicySource, перезапуск с доступным снимком | `BBdb` |
| EmbeddedResourcePolicySource, файл ролей удалён перед перезапуском | `shareddb` |
| Ranger Admin, первая загрузка | `Aadb` |
| Ranger Admin, перезапуск с доступным снимком | `Aadb` |
| Ranger Admin, HTTP 304 на все запросы ролей после перезапуска | `shareddb` |
| Ranger Admin, HTTP 500 на все запросы ролей после перезапуска | `shareddb` |

Gson в EmbeddedResourcePolicySource сохраняет порядок ролей из массива. RangerAdminRESTClient читает этот массив через JsonUtilsV2 в HashSet. На порядок вложенных ролей также влияет HashSet, который создаёт RangerRolesUtil. MultiSource ведёт собственную версию загрузки. Действующий экземпляр сохраняет роли после 304. После перезапуска новый экземпляр запрашивает их с версии `-1`. Если в ответе нет снимка, преобразование email использует обычное имя `shared`. В проверке участвуют исходные `RangerEmbeddedAuthorizer`, `RangerMultiSourceUserStoreRetriever` и зарегистрированный HTTP-ресурс. [140 публичных ответов](role-reader-http.json)

Для 48 снимков оба исходных декодера дополнительно дают 96 наблюдений. Сравниваются хеш каждого объекта RangerRole, порядок пользователей и их ролей, атрибуты из двух ролевых источников и владелец адреса. В генераторе есть вложенные и циклические роли, совпадающие хеши строк, флаг администратора, группы и составные значения options. [Генератор Java](../../../oracle/userstore/RoleDecoderOracle.java) · [Эталон](role-readers.json.gz)

```sh
docker compose run --rm dev go test -count=1 -run 'Test(RoleReadersAgainstRanger|DecodedRoleOwnersAgainstRanger|RoleReaderThroughEmbeddedHTTP|RoleMetadata)' ./internal/model ./internal/userstoreretriever ./internal/refresher
docker compose -f oracle/experiments/http-string-identity/product-email/compose.yaml run --rm --build role-user-order role-readers verify
```

### Метаданные роли и выбор владельца

На выбор владельца общего email влияет в том числе `RangerRole.hashCode()`. В контрольном снимке у дочерней роли есть число `9223372036854775808`, непарный суррогат в описании и два различных ключа во вложенном объекте. Gson и Jackson читают числа в `options` разными типами. При обычной загрузке встроенный источник разрешает SELECT в `BBdb`, Ranger Admin — в `Aadb`. При перезапуске без ролей запрос проходит в `shareddb`. Сверены 140 HTTP-ответов Java в семи профилях и ещё 20 ответов Go при повторном 304 в работающем процессе. Предыдущая версия Go возвращала HTTP 500 в 20 из этих 160 сравнений. [Исходный JSON ролей](role-option-pair.json) · [Эталон HTTP](role-option-http.json)

Для 39 снимков Java фиксирует хеш дочерней роли и владельца email до и после `dedupStrings()` для каждого из двух источников. Go проверяет все 78 хешей, в том числе после записи и повторного чтения JSON, и все 156 наблюдений владельца. Включены большие целые, переполнение и потеря значимости чисел с плавающей точкой, отдельные кодовые единицы UTF-16 в ключах и значениях и вложенные карты и массивы. [Исходные JSON и наблюдения Java](role-metadata.json)

Go связывает порядок с реально прочитанным источником. Если у объектов RangerRole совпадает полный хеш в корзине, которая может превратиться в дерево, JDK может использовать идентичность объекта в памяти. Для таких снимков сохраняется проверка порядка по данным самих членств и по конечным корзинам пользователей. Такой же запасной путь действует для нескольких различных ролей с одним именем и явно переданных `null`-списков членов.
