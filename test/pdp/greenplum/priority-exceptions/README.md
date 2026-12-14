# Приоритеты и исключения в политиках Greenplum

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../README.md).

В наборе 32 таблицы. К каждой относятся три политики. Первая разрешает группе `readers` право SELECT. Вторая запрещает его группе `restricted`. Третья разрешает группе `backup` право SELECT и группе `writers` право INSERT. Определение сервиса взято из [корпуса прав на объекты](../object-rights-http/policies.json).

Для первых двух политик независимо выбирается обычный или повышенный приоритет. Ещё три переключателя задают исключение из разрешения для группы `excepted`, исключение из запрета для неё же и флаг `isDenyAllElse` у запрещающей политики. Для каждого сочетания восемь пользователей запрашивают SELECT отдельно и SELECT вместе с INSERT. Дополнительно для каждой таблицы запрашиваются права через `permissions`. Получаются 512 запросов авторизации и 32 запроса ACL. [Пользователи и группы](subjects.json) · [Генератор](https://github.com/mmarti42/port/blob/7bb4d11ab20e40b543f6031a3f38675d5a2e3e30/oracle/pdp/wire/GreenplumPriorityCorpus.java)

В Apache Ranger 2.9.0 член обеих групп `readers` и `restricted` с обычными приоритетами получил DENY по политике 92001. При повышении приоритета разрешения результат сменился на ALLOW по политике 92048. При повышении приоритета обеих политик получился DENY по политике 92073. Для пользователя без групп `isDenyAllElse` меняет причастность политики к отказу с ID −1 на ID 92004. Сохранены 89 ответов ALLOW, 423 DENY и 32 ACL. Четырнадцать именованных примеров дополнительно проверяют смысл матрицы при пересоздании эталона. [Примеры](witnesses.json) · [Условия](policies.json) · [Полные запросы и ответы](http.json.gz)

Сравнение Go проверяет HTTP-статус, тип содержимого и полный JSON сразу после установки и после восстановления кеша. Для запуска из корня репозитория выполните

```sh
docker compose run --rm dev go test -count=1 -v -run '^TestGreenplumPriorityExceptions$' ./internal/pdprest
docker compose --profile verification run --rm --build parity
```

Для явного пересоздания эталона из реального Apache Ranger используйте

```sh
docker compose --profile verification run --rm --build -v .:/work --entrypoint java parity -Duser.timezone=UTC --add-opens java.base/java.lang=ALL-UNNAMED -cp '/oracle/pdp/classes:/oracle/pdp/lib/*:/oracle/classes:/oracle/resources:/oracle/lib/*:/oracle/jupiter.jar' GreenplumPriorityCorpus record /work/testdata/greenplum /work/out/priority-record
```

Генератор запишет данные в `out/priority-record/priority-exceptions`. Обычный профиль `parity` пересобирает входы и сверяет ответы с зафиксированным файлом.
