# Карта для разработчика

- Одиннадцать GUC для опроса Ranger объявлены в [модуле sdp_authz](../../greenplum/native/sdp_authz.c). При старте координатора `gp_pdp` загружает `sdp_authz.so`. Адрес Ranger задаётся через `sdp_authz.ranger_url`, имя сервиса — через `sdp_authz.service`. [Справочник GUC](../../README.md#параметры-конфигурации-greenplum-guc)
- Начните с [соответствий Java ↔ C++](../../cpp/CLASS-MAP.md). Точные пути и хеши исходников Apache Ranger 2.9.0 указаны в [реестре](../RANGER-2.9.0-INVENTORY.tsv).
- От публичного запроса проследите вызов [RangerPolicyEngine](../../cpp/include/ranger/engine.hpp) до [реализации](../../cpp/src/). Сравните тот же снимок и запрос с Java PDP на Linux или в Docker. [Команды и наборы](verification.md)
- Тестовый хук `gp_pdp` вызывает `sdp_authz_check()` из публичного C-заголовка. В `sdp_authz.so` точка входа передаёт запрос в `pg_dsm.c` для проверки в вызывающем бэкенде. Этот же модуль регистрирует воркер и публикует поколения политик. [Клиент](../../greenplum/native/gp_pdp.c) · [Публичный заголовок](../../greenplum/native/sdp_authz.h) · [Управление DSM](../../greenplum/dsm-runtime/pg_dsm.c) · [Сценарии GP6](../../greenplum/dsm-runtime/README.md)

Инвентаризация исходных тестов Apache содержит имена методов и хеши файлов. Историческая классификация включает ссылки на тесты прежней реализации. Эти пути доступны на ревизии, указанной в отчёте. [Реестр методов Apache](ranger-tests.json) · [Классификация](ranger-tests-review.json)
