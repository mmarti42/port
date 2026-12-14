# Справочные таблицы sdp_authz

Эти семь файлов `.inc` содержат константы C++. Компилятор встраивает их в `sdp_authz.so`, чтобы движок воспроизводил поведение JDK 17 при проверке политик Ranger. Обновление снимка политик в DSM не меняет эти данные.

## Сравнение и преобразование регистра

| Файл | Для чего нужен | Исходные данные |
|---|---|---|
| [ranger_casefold.inc](ranger_casefold.inc) | [Сопоставление ресурсов](../../ranger/resource_matcher.cpp) без учёта регистра. При `ignoreCase=true` имена `Отчёты` и `отчёты` совпадают. Та же таблица используется при [сравнении обратных ссылок в регулярных выражениях](../../ranger/java_ci_reference.cpp) в режиме Unicode. | [unicode17.json.gz](../unicode/unicode17.json.gz) |
| [ranger_lowercase.inc](ranger_lowercase.inc) | [Перевод строки в нижний регистр](../../ranger/java_text.cpp). Содержит соответствия букв и правила определения границ слов. Например, греческая `Σ` в конце слова превращается в `ς` (`ΟΣ → ος`), а в середине — в `σ` (`ΟΣΑ → οσα`). | JDK 17, [GenerateJavaTables.java](../GenerateJavaTables.java) |
| [ranger_namecase.inc](ranger_namecase.inc) | [Преобразование имён пользователей и групп](../../ranger/java_text.cpp). Содержит соответствия для верхнего регистра, включая замену одной буквы несколькими (`ß → SS`), и классы комбинируемых знаков для языковых правил регистра. | JDK 17, [GenerateJavaTables.java](../GenerateJavaTables.java) |

## Регулярные выражения

[RangerNameMapper](../../ranger/name_mapper.cpp) применяет регулярные выражения при преобразовании имён пользователей и групп перед проверкой прав.

| Файл | Для чего нужен | Исходные данные |
|---|---|---|
| [ranger_regex_properties.inc](ranger_regex_properties.inc) | Определяет классы символов, границы слов и графем. Например, `\p{Lu}` находит прописную букву, а `\X` может сопоставить букву и следующий за ней знак ударения как один символ. | [unicode17.json.gz](../unicode/unicode17.json.gz), [grapheme17.json.gz](../unicode/grapheme17.json.gz) |
| [ranger_regex_names.inc](ranger_regex_names.inc) | Позволяет [найти символ по его имени в Unicode](../../ranger/name_mapper.cpp). Например, `\N{COMMERCIAL AT}` в шаблоне обозначает `@`. | [unicode17_names.json.gz](../unicode/unicode17_names.json.gz) |
| [ranger_regex_canonical.inc](ranger_regex_canonical.inc) | При включённой [канонической эквивалентности](../../ranger/java_canonical.cpp) позволяет распознать разные записи одного символа. Например, `é` можно записать одним кодом `U+00E9` или последовательностью `e` и ударения (`U+0065 U+0301`). | [canonical17.json.gz](../unicode/canonical17.json.gz), [grapheme17.json.gz](../unicode/grapheme17.json.gz) |

## Расписания политик

[ranger_zone_offsets.inc](ranger_zone_offsets.inc) содержит идентификаторы часовых поясов JDK и базовые смещения от UTC в секундах. Например, для `Europe/Moscow` записано `10800` (UTC+3). [Проверка расписания](../../ranger/validity_schedule.cpp) использует справочник для проверки поля `timeZone`, обработки зон с фиксированным смещением и расчётов для дат до 1900 года. Переходы на летнее и зимнее время рассчитывает [ICU4C](../../ranger/time_zone.cpp).

Исходные данные хранятся в [jdk17-raw-offsets.txt](../tzdb/jdk17-raw-offsets.txt).

## Обновление

В именах исходных файлов `17` означает версию JDK. [Генератор на Python](../generate_tables.py) строит пять таблиц по четырём архивам `.json.gz` и списку смещений часовых поясов. [Генератор на Java](../GenerateJavaTables.java) записывает `ranger_lowercase.inc` и `ranger_namecase.inc` напрямую из JDK 17.

Для обычной сборки достаточно файлов `.inc` из этого каталога. При смене эталонной JDK или обновлении исходных данных следуйте [инструкции по обновлению таблиц](../../../docs/engine.md#обновление-таблиц).
