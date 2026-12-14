# Пересечения политик в публичном API Greenplum

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

В наборе 800 разных HTTP-запросов. Apache Ranger 2.9.0 через Jersey выполняет 396 запросов `authorize`, 396 `authorizeMulti` и 8 `permissions`. У Go те же входные JSON и четыре документа сервиса. Проверяется ответ сразу после установки и после запуска нового экземпляра с сохранённым кешем.

Генератор берёт снимки ролей, пользователей, тегов, ресурсных и зональных политик из набора `base-plugin`. Определения масок и фильтров берутся из `embedded/typed-results.json`. Пять дополнительных политик создают конфликт разрешения и запрета, исключение, маски столбцов и фильтр строк. Сочетания строятся по восьми формам ресурса, девяти профилям пользователя и трём наборам прав. Для пяти профилей на трёх ресурсах дополнительно проверяется время за миллисекунду до начала, на обеих границах и за миллисекунду после конца окна. Для `permissions` субъект не требуется. [Оси перебора](axes.json) · [Дополнительные политики](overlay.json) · [Генератор](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/pdp/wire/GreenplumInteractionCorpus.java)

Наблюдения Java включают 51 итоговый ALLOW, 669 DENY, 72 PARTIAL и восемь ответов с ACL. Например, у `tag-user` запрос к `sales.orders` получает право SELECT по теговой политике 200, фильтр `region = 'north'` по зональной политике 90104 и маску для столбца `account` по политике 90103. Столбец `amount` остаётся доступен в исходном виде. В другом запросе начало окна меняет результат с ALLOW по политике 200 на DENY по политике 90101. Выбранные признаки этих сценариев проверяются также при записи нового эталона. [Контрольные примеры](witnesses.json)

Каждый случай имеет стабильное имя, метод, тело запроса, HTTP-статус, тип содержимого и полный JSON эталона. Восемь ответов ACL содержат отдельные записи для субъектов и прав. Обновление эталона разрешается только из исходного Java-движка. Обычный запуск сравнивает с уже зафиксированным файлом и не перезаписывает его. [Снимок политик](policies.json) · [Запросы и ответы в gzip](http.json.gz)

```sh
docker compose run --rm dev go test -count=1 -v ./internal/pdprest -run '^TestGreenplumAcceptanceInteractions$'
docker compose --profile verification run --rm --build parity
```

Чтобы изучить отдельный случай, распакуйте `http.json.gz` и найдите запись по `name`. Например, `authorize/sales-children/tag-user/inside/select` содержит одновременно право, маску и фильтр.

При намеренном расширении корпуса соберите профиль `parity` и запустите следующую команду из корня репозитория. Она запишет новый снимок, запросы, полные наблюдения Java и архив в `out/acceptance-record/acceptance-interactions/`. Сравните их с предыдущей версией перед обновлением фиксированных файлов и числа случаев в тесте Go.

```sh
docker compose --profile verification run --rm --build -v .:/work --entrypoint java parity -Duser.timezone=UTC --add-opens java.base/java.lang=ALL-UNNAMED -cp '/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar' GreenplumInteractionCorpus record /work/testdata/greenplum /work/out/acceptance-record
```
