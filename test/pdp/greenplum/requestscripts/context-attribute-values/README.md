# Повторное чтение атрибута контекста

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

Политика вызывает `ctx.getRequestContextAttribute('left')` дважды в одном выражении. В Ranger этот getter вызывает Java `toString()` у значения из `additionalInfo`. При сравнении через `===` и `!==` Rhino учитывает идентичность возвращённого объекта. Например, для JSON-числа `17` два чтения дают разные строки, а для текста `"17"` дают ту же ссылку. Для `true` повторное чтение тоже даёт одну ссылку. Контрольное условие вызывает JavaScript `String(...)` с обеих сторон и сравнивает тексты.

Три условия проверяются на 36 входах. Среди них границы Integer и Long, BigInteger, конечные Double, переполнение Double до обеих бесконечностей, пустые и непустые списки и карты, отсутствующий ключ и JSON null. Ranger вернул 72 разрешения и 36 отказов. До исправления Go расходился с Java на 60 из 108 запросов в каждой фазе. [Все входы](inputs.json) · [Контрольные исходы](witnesses.json) · [Запросы и полные ответы Java](http.json.gz)

Для сравнения Go с зафиксированными ответами сразу после установки и после восстановления кеша выполните

```sh
docker compose run --rm dev go test -count=1 -v -run '^TestContextAttributeStringIdentity$' ./internal/pdprest
```

Профиль `parity` воспроизводит ответы через Jersey и Ranger 2.9.0. Чтобы записать эталон в отдельный каталог, выполните из корня репозитория

```sh
docker compose --profile verification run --rm --build -v .:/work --entrypoint java parity -Duser.timezone=UTC --add-opens java.base/java.lang=ALL-UNNAMED -cp '/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar' ContextAttributeCorpus record /work/testdata/greenplum /work/out/context-probe
```
