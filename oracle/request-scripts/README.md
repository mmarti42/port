# Выборка тестов RangerRequestScriptEvaluatorTest

Docker компилирует шесть JUnit-методов из Apache Ranger 2.9.0, поле `scriptEngine`, метод `createRequest` и его зависимость `TestStringUtil.mapFromStrings`. Тела методов, лицензии и объявления классов скопированы побайтно из коммита `0aad6958efb0bd40b1fcac28a7cab2837e80e20e`. [Имена тестов](verify) · [Контрольные суммы файлов, входящих в сборку](sources.sha256)

Для независимой проверки смонтируйте каталог с исходниками указанного коммита в сервис `dev`. Команда проверит SHA-256 двух полных файлов Apache, извлечёт выбранные диапазоны строк и сравнит оба результата с файлами в `src/`. Замените `/path/to/ranger` путём к локальной копии Ranger с исходными LF.

```sh
docker compose run --rm -v /path/to/ranger:/upstream:ro dev sh oracle/request-scripts/verify-upstream /upstream
docker compose --profile verification run --rm --build --entrypoint sh parity /oracle/request-scripts/verify
```
