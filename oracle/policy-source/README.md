# Именованные источники политик Greenplum

В Ranger 2.9.0 `RangerEmbeddedAuthorizer.createPlugin` передаёт конфигурацию сервиса и `ranger.authz.app.type` в `RangerAuthzPlugin`. При инициализации `RangerPluginConfig` использует тип сервиса вместо пустого идентификатора приложения. Сервис `gpdb_dev` может выбрать любой из двух источников параметром `ranger.authz.default.policy.source.impl`. Параметры каталога оканчиваются на `policy.source.embedded_resource.path` и `policy.source.local_folder.path`. [RangerEmbeddedAuthorizer](../embedded/RangerEmbeddedAuthorizer.java) · [RangerPluginConfig](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/authorization/hadoop/config/RangerPluginConfig.java)

| Проверка | Вход и наблюдаемый эффект |
|---|---|
| 10 исходных методов | Пять JUnit Jupiter методов в каждом классе читают политики, роли, теги и пользователей. Проверяются обычное имя, игнорирование лишнего appId, запасное имя с appId и отсутствие обоих вариантов. Восемь JSON и оба класса сохранены побайтно. [Хеши](sources.sha256) |
| 6 HTTP-ответов | Реальный RangerEmbeddedAuthorizer и Go PDP получают четыре документа Greenplum с разными префиксами для одного сервиса. Полный JSON с `ALLOW` по политике 100, `ALLOW` по теговой политике 200 и `DENY` с ID −1 сравнивается в двух режимах. [Запросы и ответы](../../testdata/greenplum/policy-source/http.json) |
| 12 состояний работающего плагина | Для обоих режимов проверены первый запуск, появление обычного имени с равной версией, новая версия при прежнем mtime, новая версия при новом mtime, возврат к более ранней версии и возврат к запасному файлу. После каждого этапа Java и Go сравнивают решение и ID политики из `authorize`. Java использует штатный `refreshPoliciesAndTags()`; отдельный тест запускает полный Go HTTP-сервер с фоновым опросом. [Стадии](../../testdata/greenplum/policy-source/lifecycle.json) · [Java](NamedPolicyLifecycle.java) · [Go](../../internal/refresher/named_files_test.go) · [Go HTTP](../../cmd/ranger-pdp/named_files_test.go) |

Классы проверяют версию каждого документа независимо. Источник в classpath сохраняет первый ненулевой документ. Файловый источник проверяет доступность имени заново при чтении и сравнивает время изменения с точностью до миллисекунды. При совпадении последней известной версии поставщик возвращает `null`; значение −1 запрашивает полный документ. [EmbeddedResourcePolicySource](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/admin/client/EmbeddedResourcePolicySource.java) · [LocalFolderPolicySource](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/main/java/org/apache/ranger/admin/client/LocalFolderPolicySource.java)

Из корня проекта исходные JUnit и Go можно выполнить отдельно. Оба Java-прогона и проверки HTTP входят в образ полной сверки. [Параметры запуска](../../docs/users/operations.md#именованные-файлы-ranger)

```sh
docker compose build oracle-image
docker compose run --rm --no-deps --entrypoint sh oracle-image /oracle/policy-source/verify
docker compose run --rm --no-deps -v ./testdata/greenplum:/fixtures:ro --entrypoint sh oracle-image \
  -ec 'mkdir -p /results && sh /oracle/policy-source/verify-http'
docker compose run --rm --no-deps dev go test -count=1 ./cmd/ranger-pdp ./internal/refresher -run TestNamedFile
```
