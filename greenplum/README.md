# C++ PDP для Greenplum 6

В основном стенде bgworker на координаторе загружает политики из Ranger, компилирует их и публикует в DSM. SQL-бэкенд вызывает C++-движок `sdp_authz` при проверке прав. Поставочная библиотека собирается без Kafka. В отдельной сборке для демонстрации аудита задано `gp_pdp.audit_enabled = on`. Если правила Ranger требуют аудит, SQL-бэкенд отправляет события напрямую в Kafka. После подтверждения всех записей при `PERMIT` запрос продолжает выполнение с учётом штатных прав Greenplum, при `DENY` получает SQLSTATE `42501`. Ошибка доставки обязательного аудита останавливает запрос с `08006`. [Сборка, настройки и проверка обновления политик](dsm-runtime/README.md)

Из корня репозитория запустите в Docker стенд с Kerberos и проверку аудита.

```sh
docker compose -f greenplum/dsm-runtime/kerberos/compose.yaml -f greenplum/dsm-runtime/kerberos/kafka.yaml --profile sql --profile build up -d --wait --build ranger-admin gp6
docker compose -f greenplum/dsm-runtime/kerberos/compose.yaml -f greenplum/dsm-runtime/kerberos/kafka.yaml --profile sql exec -T --user gpadmin gp6 bash -ec '. /usr/local/greenplum-db/greenplum_path.sh && exec python3 /opt/gp-pdp/dsm-tests/verify_kafka.py --demo'
```

Драйвер выполняет `SELECT` и `INSERT` от имени `alice` для `analytics.public.orders`. В выводе потребителя Kafka ожидаются два события с `result=1` для чтения и `result=0` для записи. [Драйвер демонстрации](dsm-runtime/kerberos/verify_kafka.py)

| Каталог | Назначение |
|---|---|
| [native/](native/) | C-расширение GP6, хук проверки прав SQL и общий интерфейс результата |
| [dsm-runtime/](dsm-runtime/) | Публикация снимков политик в DSM, проверка доступа в бэкенде и доставка аудита в Kafka |
| [cpp-runtime/](cpp-runtime/README.md) | Отдельный стенд, где проверку выполняет сам bgworker. В нём проверяются исключения C++ и восстановление GP6 после гибели воркера |
| [../cpp/](../cpp/) | Реализация движка и сравнение результатов с Java PDP |
