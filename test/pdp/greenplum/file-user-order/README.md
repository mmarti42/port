# Имена из файла MultiSource

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

Для преобразования email в имя Ranger строит индекс пользователей в порядке обхода опубликованного `userAttrMapping`. Если адрес повторяется, в индексе остаётся последнее имя. Здесь `Aa` и `BB` имеют одинаковый `String.hashCode()`. На реальном HTTP-запросе запись `Aa` перед `BB` даёт разрешение на базу `BBdb`, а порядок `BB`, затем `Aa` разрешает `Aadb`. Повтор в последней строке обновляет значение `BB` на общий адрес. Разрешения заданы обычными политиками на пользователей. [Политики](policies.json) и [HTTP-запросы](cases.json).

Для 36 конфигураций проверены 39 файлов, включая Java Properties с экранированием, повторяющиеся ключи, один или несколько адресов, корзины с коллизиями, рост таблицы и объединение файлов. Эталон вызывает `GetFromDataFile`, `RangerMultiSourceUserStoreRetriever`, `RangerUserStore.dedupStrings`, `JsonUtils` для записи и восстановления кеша и `RangerUserStoreUtil.getUserNameFromEmail`. На Temurin 17.0.21+9 и Apache Ranger 2.9.0 совпали 144 порядка и все 596 выборов владельца. Версия `da19517` давала 40 совпадений порядка и 148 однозначных совпадений имени. [Файлы](../userstore/file-order.json) и [исходные наблюдения Java](../userstore/file-order-expected.json).

Публичный тест проверяет 80 полных HTTP-ответов. На `da19517` совпадали 72. В восьми случаях при запросе с общим email Go возвращал ошибку, а Ranger отвечал HTTP 200 с конкретным решением. После удаления файла и перезапуска исходный MultiSource возвращает пустую карту, которая заменяет прочитанные из кеша данные. Поэтому обычное преобразование `shared@lab.test` даёт имя `shared`. Проверка на уровне модели отдельно воспроизводит чтение самого сохранённого кеша до повторного опроса источника. [Эталонные HTTP-ответы](java-http.json).

Go воспроизводит порядок `Properties.load(InputStream)` в JDK 17, включая обход `ConcurrentHashMap`, затем обе карты `HashMap` из `stringPropertyNames` и `GetFromDataFile`. Для другой версии Java нужен повторный эталонный прогон. Для пользователей из ролей есть [отдельная проверка двух декодеров Ranger](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/userstore/RoleOrderOracle.java).

Проверка Go:

```sh
docker compose run --rm dev go test -count=1 -v ./internal/userstoreretriever ./internal/pdprest -run 'Test(StockFileUserOrder|FileEmailOrderThroughEmbeddedHTTP)$'
```

Оригинальный JUnit входит в `docker compose --profile verification run --rm --build parity`. Для исходного HTTP-плагина с реальным заполнением кеша и последующим перезапуском:

```sh
docker compose -f oracle/experiments/http-string-identity/product-email/compose.yaml run --rm --build verifier
```
