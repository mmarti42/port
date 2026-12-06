# Именованные источники политик Greenplum

В Ranger 2.9.0 `RangerEmbeddedAuthorizer.createPlugin` передаёт конфигурацию сервиса и `ranger.authz.app.type` в `RangerAuthzPlugin`. При инициализации `RangerPluginConfig` использует тип сервиса вместо пустого идентификатора приложения. Сервис `gpdb_dev` может выбрать любой из двух источников параметром `ranger.authz.default.policy.source.impl`. Параметры каталога оканчиваются на `policy.source.embedded_resource.path` и `policy.source.local_folder.path`. [RangerEmbeddedAuthorizer](../embedded/RangerEmbeddedAuthorizer.java) · [RangerPluginConfig](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/authorization/hadoop/config/RangerPluginConfig.java)

| Проверка | Вход и наблюдаемый эффект |
|---|---|
| 10 исходных методов | Пять JUnit Jupiter методов в каждом классе читают политики, роли, теги и пользователей. Проверяются обычное имя, игнорирование лишнего appId, запасное имя с appId и отсутствие обоих вариантов. Восемь JSON и оба класса сохранены побайтно. [Хеши](sources.sha256) |
| 6 HTTP-ответов | RangerEmbeddedAuthorizer получает четыре документа Greenplum с разными префиксами для одного сервиса. Полный JSON с `ALLOW` по политике 100, `ALLOW` по теговой политике 200 и `DENY` с ID −1 сравнивается в двух режимах. [Запросы и ответы](../../testdata/greenplum/policy-source/http.json) |
| 12 состояний работающего плагина | Для обоих режимов проверены первый запуск, появление обычного имени с равной версией, новая версия при прежнем mtime, новая версия при новом mtime, возврат к более ранней версии и возврат к запасному файлу. После каждого этапа сравниваются решение и ID политики из `authorize`. Тест использует штатный `refreshPoliciesAndTags()`. [Стадии](../../testdata/greenplum/policy-source/lifecycle.json) · [Java](NamedPolicyLifecycle.java) |

Классы проверяют версию каждого документа независимо. Источник в classpath сохраняет первый ненулевой документ. Файловый источник проверяет доступность имени заново при чтении и сравнивает время изменения с точностью до миллисекунды. При совпадении последней известной версии поставщик возвращает `null`; значение −1 запрашивает полный документ. [EmbeddedResourcePolicySource](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/admin/client/EmbeddedResourcePolicySource.java) · [LocalFolderPolicySource](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/admin/client/LocalFolderPolicySource.java)

Выполните исходные JUnit и проверки HTTP в образе Java-эталона.

```sh
docker compose build oracle-image
docker compose run --rm --no-deps --entrypoint sh oracle-image /oracle/policy-source/verify
docker compose run --rm --no-deps -v ./testdata/greenplum:/fixtures:ro --entrypoint sh oracle-image \
  -ec 'mkdir -p /results && sh /oracle/policy-source/verify-http'
```
