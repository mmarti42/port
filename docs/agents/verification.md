# Проверки и добавление паритета

Для C++-движка используйте `docker compose --profile cpp --profile verification run --rm --build cpp-parity`. Изменение поведения требует прогона одного и того же снимка и запросов в нативном движке и Apache Ranger 2.9.0. Случаи с отключённым JavaScript проверяются по контракту проекта. [Интерфейс и ручной запуск](../../cpp/README.md) · [Карта классов](../../cpp/CLASS-MAP.md)

Для локализации расхождения передайте имя набора, например `docker compose run --rm --build -e RANGER_CPP_PARITY_SUITE=interactions cpp-parity`. Есть наборы `acl`, `audit`, `cache`, `composite`, `conditions`, `enrichers`, `geo`, `graphemes`, `hierarchies`, `identity`, `interactions`, `loop-state`, `matchers`, `names`, `scope`, `stock`, `subjects`, `tags`, `tokens`, `transforms`, `utf16`, `zones`. Полная команда запускает также календарные проверки, прямое сравнение преобразованных имён и тест API с несколькими читателями. Счётчики решений, ACL, отказов по JavaScript, диагностик для RegEx и календарных наблюдений измеряют разные результаты. Сохраняйте их раздельно в отчёте. [Точка входа](../../cpp/tests/verify.sh) · [Стенд Ranger](../../cpp/tests/GreenplumParity.java)

Отдельный прогон исходных тестов и сценариев Java доступен командой `docker compose --profile verification run --rm --build parity`. Для сравнения C++ с Java используйте `cpp-parity`. [Корпус Apache](../../testdata/apache/) · [Сценарии Greenplum](../../testdata/greenplum/)

## Вызов PDP из процесса Greenplum 6

Для публикации политик в DSM запустите проект Compose из `greenplum/dsm-runtime` и его `verify.py`. Драйвер меняет политику через Ranger Admin, сопоставляет версию и размер образа с фактическим объектом в `/dev/shm`, проверяет решение удержанного поколения и следующее решение в открытой SQL-сессии. Отдельные сценарии проверяют `dsm_resize()`, ответ 304 и повторную публикацию после `ENOSPC`. [Команды и границы проверки DSM](../../greenplum/dsm-runtime/README.md) · [Драйвер](../../greenplum/dsm-runtime/verify.py)

Для изменений Kerberos в нативном загрузчике запустите отдельный проект `greenplum/dsm-runtime/kerberos`. Проверьте начальный 200, штатный 304, отказ Ranger клиенту без права скачивания, SQLSTATE `42501`, восстановление после замены keytab и загрузку сменившейся политики после истечения первого TGT. Тест `kerberos_cache_test.py` дополнительно проверяет, что ошибка входа по keytab закрывает доступ даже при действующем внешнем кеше. [Команды Docker](../../greenplum/dsm-runtime/README.md#проверка-с-ranger-admin-в-docker) · [Интеграционный тест](../../greenplum/dsm-runtime/kerberos/verify_keytab.py) · [Проверка изоляции кеша](../../greenplum/dsm-runtime/kerberos_cache_test.py)

При изменении обработки ошибок обновления проверьте `refresh_blocked`, SQLSTATE `42501`, причину в DETAIL и `Policy ID -1`. Обязательные переходы включают холодный запуск, сбой при ранее разрешённом SELECT, ошибку во время проверки и восстановление по тому же номеру версии. В отдельном профиле `faults` адрес тестового HTTP-сервера доступен только на loopback выделенного GP6. [Порядок запуска](../../greenplum/dsm-runtime/README.md#как-повторить) · [Проверки ответов HTTP через SQL](../../greenplum/dsm-runtime/refresh_fault_test.py)

При изменении представления имён проверьте в этом же контейнере `python3 /opt/gp-pdp/dsm-tests/image_test.py`. Тест проверяет доступ после повторного отображения DSM по другому адресу, границы 63/64 байта, смешанные шаблоны, фильтры аудита и зоны. Сверка решений и ACL с Java в `cpp-parity` проходит как через обычный движок, так и через `freeze()` с массивом имён и последующий `thaw()`. Для сравнения частной памяти до и после используйте одинаковые снимки в `measure_objects.py`. [Проверки C ABI](../../greenplum/dsm-runtime/image_test.py) · [Сравнение с Java](../../cpp/tests/ResourceScopeParity.java) · [Методика измерения](../../greenplum/dsm-runtime/README.md#сколько-памяти-занимают-объекты-c-в-одном-бэкенде)

Для исключений при вычислении решения внутри воркера используйте отдельный проект Compose в `greenplum/cpp-runtime`. Протокол проверки должен содержать SQLSTATE и причину отказа, PID воркера и открытых соединений до и после события, строки на обоих сегментах и запись postmaster о причине аварии. Драйвер выполняет запросы к таблице с реальными правами GP6 и снимком из репозитория. [Команды для C++ и результаты](../../greenplum/cpp-runtime/README.md)

## Аудит

Проверяйте выбор события по политике и фильтрам Ranger, поля события и доставку в Kafka. Независимый потребитель на стенде сверяет ресурс, операцию, решение и ID политики для разрешённого SELECT и отклонённого INSERT. [Проверка](../../greenplum/dsm-runtime/kerberos/verify_kafka.py) · [Результаты](../../greenplum/dsm-runtime/kerberos/kafka-results.jsonl)

Исторические отчёты рядом с фикстурами `testdata/` включают команды Go. Их окружение сохранено в [ревизии `2af2d8d`](https://github.com/mmarti42/port/tree/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2).
