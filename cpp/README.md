# Движок Ranger для Greenplum на C++

Библиотека C++17 вычисляет решение ACCESS в процессе вызывающего приложения. На вход конструктора поступает готовый документ `ServicePolicies` с `serviceDef.name = "greenplum"` и массивом `policies`. Имя экземпляра `serviceName` может быть своим. Один экземпляр движка обслуживает несколько проверок. Разрешения пользователя вычисляются для переданных групп и ролей. Получение снимка, разрешение членства в ролях и применение решения к SQL выполняет вызывающая сторона.

## Проверка в Docker

Обе команды запускаются из корня репозитория. Первая собирает CLI с библиотекой, вторая сверяет решения C++ с движком Apache Ranger 2.9.0 из Java-образа проекта.

```sh
docker compose build cpp-engine
docker compose --profile verification run --rm --build cpp-parity
```

Для ручной проверки подайте по одному JSON-запросу на строку. В PowerShell этот пример проверяет право `select`, а затем `insert` у пользователя `alice` на таблицу `analytics.public.orders`.

```powershell
@(
  '{"user":"alice","accessType":"select","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}'
  '{"user":"alice","accessType":"insert","resource":{"elements":{"database":"analytics","schema":"public","table":"orders"}}}'
) | docker compose run --rm -T cpp-engine /data/testdata/greenplum/greenplum_access.json
```

Политика № 101 версии 7 разрешает чтение и явно запрещает запись. CLI печатает по одному ответу на строку. На Linux с готовым файлом запросов используйте перенаправление стандартного ввода.

```sh
docker compose run --rm -T cpp-engine /data/testdata/greenplum/greenplum_access.json < requests.jsonl
```

## Вызов из C++

В проекте на CMake подключите каталог `cpp/` из полного checkout этой ветки и свяжите вызывающий модуль с целью `ranger_greenplum_engine`. Для сборки нужны компилятор C++17 под целевую Linux-систему, CMake, Python 3 и заголовки nlohmann/json версии 3.11 или новее. Python используется при сборке для генерации таблицы регистра символов Java 17.

```cmake
add_subdirectory(vendor/port/cpp)
target_link_libraries(my_greenplum_module PRIVATE ranger_greenplum_engine)
```

```cpp
#include "ranger/engine.hpp"

ranger::RangerPolicyEngine engine(snapshot);
nlohmann::json result = engine.evaluate(request);
bool permit = result.at("isAllowed").get<bool>();
```

`snapshot` и `request` имеют тип `nlohmann::json`. Поле `resource.elements` содержит компоненты имени объекта по определению сервиса. В запросе можно передать `userGroups`, `userRoles` и `resource.ownerUser`. Ответ содержит `isAllowed`, `isAccessDetermined`, `isAudited`, `policyId` и `policyVersion`. Если запрос не получил разрешения, вызывающая сторона отказывает в доступе, в том числе при `isAccessDetermined=false`.

Ошибка загрузки снимка или обработки запроса приходит в виде исключения C++. Вызывающая сторона должна обработать его до возврата в C-код и разрешать доступ только после успешного `evaluate`. CLI завершает работу с кодом 2 при ошибке открытия или подготовки снимка. Ошибка отдельного запроса возвращает JSON с полем `error`, последующие строки продолжают обрабатываться, итоговый код равен 1.

## Область первой версии

Движок предназначен для одиночных запросов ACCESS по ресурсным политикам Greenplum. В область входят записи разрешения и запрета, исключения, приоритет политики, пользователи, группы, готовые роли, владелец, ресурсные шаблоны и подразумеваемые права. Для применимой политики с JavaScript ожидается явный отказ с причиной `JavaScript execution is disabled`, ID и версией политики.

Снимок с активной маской столбца, фильтром строк, теговыми или зональными политиками отклоняется целиком. Следующие этапы охватывают эти типы политик, нескриптовые условия, обогащение контекста, составные проверки прав и полную семантику календаря. Для аудита сейчас доступны флаг политики и режимы `audit-all` и `audit-none`. Сервисные фильтры аудита требуют отдельного переноса. Тестовые корпуса и правила сравнения приведены в [карте переноса](CLASS-MAP.md).

Для запроса указывайте одно конкретное право. Составные запросы с `_any` и `ALLACCESSTYPES` выходят за эту границу. Имена в `resource.elements` передаются строками. Для подстановки `{имя}` из `context["token:имя"]` используйте строковое или логическое значение. При встрече числового или составного значения такого токена движок возвращает ошибку, поскольку его преобразование в строку зависит от Java-типа.
