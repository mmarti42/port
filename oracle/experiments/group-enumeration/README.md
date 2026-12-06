# Значения Java-множества в for each

В Ranger 2.9.0 с Rhino 1.9.1 и закреплённым JDK 17 цикл `for each(var g in ctx.getUserGroups())` получает члены Java-объекта. В измеренном `Collections.UnmodifiableSet` это 24 функции, булево свойство `empty` и сырой `java.lang.Class`. Имя группы `staff` в этом перечислении отсутствует. Обычный способ проверить членство — `ctx.isInGroup('staff')`.

```javascript
var count = 0;
for each (var member in ctx.getUserGroups()) count++;
count === 26
```

Это условие разрешает доступ даже при пустом множестве групп. Следующее условие получает DENY после ошибки Rhino `InternalError` на значении `class`.

```javascript
var functions = 0;
for each (var member in ctx.getUserGroups()) {
    if (typeof member === 'function') functions++;
}
functions === 24
```

## Воспроизведение

Выполните команды из корня репозитория. Первый запуск компилирует небольшой наблюдатель рядом с исходными библиотеками Ranger. Он повторяет 33 условия в трёх отдельных JVM, проверяет порядок всех Java-членов и выполняет 78 настоящих HTTP-запросов через Jersey и `RangerEmbeddedAuthorizer`.

```sh
docker compose --profile verification run --rm --build -v .:/work --entrypoint sh oracle-image /work/oracle/experiments/group-enumeration/verify.sh
```

Исходные 78 HTTP-ответов сравниваются целиком после установки и после восстановления кеша. Отдельный набор из 33 исторических условий на `ad706a5` дал 31 ALLOW и два DENY. В каждом случае совпали решение, причина, ID и версия политики. Шесть диагностик выполнения в таблице с `3c7cb9b` относятся к прежней реализации. [Политики и 78 запросов](../../../testdata/greenplum/requestscripts/group-enumeration/http.json) · [33 условия](../../../testdata/greenplum/requestscripts/group-host-controls.json) · [Строгий запуск групп](../../../testdata/greenplum/requestscripts/group-ordinary/README.md) · [Исторический протокол](verification-ordinary.json)

При перечислении `ctx.getUser()` Ranger возвращает 54 метода, свойства `empty` и `blank`, сырой `class` и новый массив `bytes` при каждом чтении. У `ctx.getUserRoles()` 26 членов. Пустое множество имеет класс `Collections$EmptySet`, непустое разделяет объекты методов и класса с `ctx.getUserGroups()`. Ссылки на методы `ctx.getUser`, `ctx.getUserRoles` и `ctx.getUserGroups` сами перечисляют ноль значений. Для проверки `DirectEvalOracle` загружает снимок ролей и вызывает авторизацию по 77 парам разрешающих и запрещающих политик в настоящем Ranger. [154 политики](../../../testdata/greenplum/requestscripts/string-role-enumeration.json) · [Снимок ролей](../../../testdata/greenplum/requestscripts/runtime-roles.json)

## Первичные источники

`NativeJavaObject.getIds()` вызывает `JavaMembers.getIds()`. Он возвращает ключи HashMap с Java-методами и bean-свойствами. `MemberBox.asGetterFunction()` возвращает сырой результат getter. Поэтому `class` попадает в цикл до преобразования в JS-обёртку. `ScriptRuntime.enumValue()` читает значение только при присваивании. `ScriptRuntime.typeof()` отвергает сырой `Class`. Изменение JDK или Rhino может изменить набор и порядок членов, проверка Java-наблюдателя при таком изменении должна остановиться.

[Архив исходников Rhino 1.9.1](https://repo.maven.apache.org/maven2/org/mozilla/rhino/1.9.1/rhino-1.9.1-sources.jar) закреплён хешем в [протоколе](verification.json). Библиотеки исполнения закреплены в [Dockerfile](../../Dockerfile).
