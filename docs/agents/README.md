# Карта для разработчика

- Одиннадцать GUC для опроса Ranger объявлены в [модуле sdp_authz](../../src/sdp_authz.c). Координатор загружает `sdp_authz.so` через `shared_preload_libraries`. Адрес Ranger задаётся через `sdp_authz.ranger_url`, имя сервиса — через `sdp_authz.service`. [Справочник GUC](../../README.md#параметры-конфигурации-greenplum-guc)
- Начните с [соответствий Java ↔ C++](../CLASS-MAP.md). Точные пути и хеши исходников Apache Ranger 2.9.0 указаны в [реестре](../RANGER-2.9.0-INVENTORY.tsv).
- От публичного запроса проследите вызов [RangerPolicyEngine](../../include/ranger/engine.hpp) до [реализации](../../src/ranger/). Сравните тот же снимок и запрос с Java на Linux. [Команды и наборы](verification.md)
- При `SDP_AUTHZ_TEST_PROBES=ON` встроенный тестовый хук вызывает `sdp_authz_check()` из публичного C-заголовка. В `sdp_authz.so` точка входа передаёт запрос в `pg_dsm.c` для проверки в вызывающем бэкенде. Этот же модуль регистрирует воркер и публикует поколения политик. [Клиент](../../src/test/gp6/hook.c) · [Публичный заголовок](../../include/sdp_authz.h) · [Управление DSM](../../src/pg_dsm.c) · [Сценарии GP6](../../test/gp6/README.md)

Инвентаризация исходных тестов Apache содержит имена методов и хеши файлов. Историческая классификация включает ссылки на тесты прежней реализации. Эти пути доступны на ревизии, указанной в отчёте. [Реестр методов Apache](ranger-tests.json) · [Классификация](ranger-tests-review.json)
