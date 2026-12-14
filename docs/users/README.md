# Использование sdp_authz

Для проверки собственных политик в приложении передайте снимок `ServicePolicies` в `RangerPolicyEngine::fromOrderedJson` и вызовите `evaluateOrdered` с запросом доступа. [Пример вызова из C++](../engine.md#вызов-из-c)

Для проверки политик через SQL используйте стенд с GP6 и Ranger Admin. [Сборка и запуск](../../README.md#проверка-в-docker) · [Настройки обновления и Kerberos](../../test/gp6/README.md)
