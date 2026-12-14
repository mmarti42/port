# Проверка PERMIT и DENY на работающем Greenplum 6

[verify-access.sql](verify-access.sql) выполняет два запроса через обычную SQL-сессию и проверяет, что решения принял движок из DSM в том же бэкенде. На клиентской машине достаточно `psql`. Можно использовать клиент из поставки GP6.

## Подготовка

Выполните [сборку модуля](../../README.md#сборка-sdp_authzso) в отдельном каталоге `out/gp6-test`, добавив к первой команде CMake `-DSDP_AUTHZ_TEST_PROBES=ON`. Установите полученную `sdp_authz.so` на тестовый координатор. Этот вариант включает встроенный хук для базы `analytics` и схемы `public` по умолчанию. Задайте `shared_preload_libraries = 'sdp_authz'` и параметры Ranger на этом стенде, перезапустите координатор. В новой тестовой базе один раз выполните `psql -X -v ON_ERROR_STOP=1 -d analytics -f test/gp6/functions.sql` от имени администратора.

- Подключитесь к координатору тестового кластера с диагностической сборкой `sdp_authz.so` и доступным снимком политик. Имя базы и схема таблицы должны совпадать с `gp_pdp.database` и `gp_pdp.schema`.
- Выберите обычную тестовую таблицу с хотя бы одной колонкой, без пользовательских триггеров и правил перезаписи. Тестовой роли нужны `USAGE` на схему и штатные права Greenplum `SELECT` и `INSERT` на таблицу.
- В действующем снимке Ranger эта роль должна иметь доступ `select` к таблице. Для `insert` нужен явный запрет с известным ID политики. Укажите этот ID при запуске.
- У подключающейся роли должны быть право вызвать `gp_pdp_dsm_status()` и возможность выполнить `SET ROLE` для тестовой роли. Функция должна находиться в `search_path` сессии. Встроенный стенд использует `gpadmin` для подключения и `alice` для проверок.

Например, для существующих роли `alice` и тестовой таблицы `public.orders` владелец может выдать в базе `analytics` права `GRANT USAGE ON SCHEMA public TO alice` и `GRANT SELECT, INSERT ON public.orders TO alice`. В Ranger создайте политику доступа для ресурса `database=analytics`, `schema=public`, `table=orders`. Для пользователя `alice` добавьте `select` в Allow Conditions и `insert` в Deny Conditions. После сохранения возьмите ID из списка политик. Поле `version` в `gp_pdp_dsm_status()` показывает версию загруженного снимка сервиса. [Пример политики из тестового стенда](ranger_lab.py)

## Запуск с Linux

Из корня репозитория укажите реквизиты своего координатора и параметры тестовой политики. В этом примере роль `alice` читает таблицу `analytics.public.orders`, а политика 41 запрещает запись.

```sh
export PGHOST=gp-coordinator.example.org
export PGPORT=5432
export PGDATABASE=analytics
export PGUSER=gpadmin

psql -X \
  -v test_role=alice \
  -v test_schema=public \
  -v test_table=orders \
  -v deny_policy_id=41 \
  -f test/gp6/verify-access.sql
```

Для аутентификации действуют настройки libpq, включая `~/.pgpass` и `PGSERVICE`. Запускайте файл отдельной командой `psql` как в примере. Он открывает собственную транзакцию и завершает её командой `ROLLBACK`.

## Как читать результат

```text
NOTICE:  PERMIT SELECT on public.orders for alice
NOTICE:  DENY INSERT on public.orders for alice: SQLSTATE 42501, Policy ID 41
NOTICE:  Backend PID 40281 performed 2 DSM evaluations
ROLLBACK
PASS GP6 DSM permit/deny
```

Для проверки чтения достаточно пустой таблицы. Для проверки записи `INSERT ... SELECT NULL WHERE false` запрашивает право вставки и формирует ноль строк. Скрипт проверяет источник ошибки по сообщению расширения и ID политики в `DETAIL`, а по счётчику DSM и PID подтверждает выполнение обеих проверок в текущем SQL-бэкенде. При неожиданном доступе, штатном отказе Greenplum, несовпадении ID или недоступном снимке `psql` завершается с ненулевым кодом. Можно проверить само утверждение, повторив команду с другим `deny_policy_id`.
