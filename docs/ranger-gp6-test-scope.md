# Тесты Apache Ranger 2.9.0 для C++ в Greenplum 6

**В план адаптации для `sdp_authz` входит 81 тестовый метод из 16 классов.** Из них 20 входят в [набор из 106 оригинальных JUnit-тестов](../test/pdp/README.md#оригинальные-тесты-apache-ranger). Ещё 61 метод находится в других классах `agents-common`. [Ход адаптации](../TODO.md#адаптация-тестов-apache-ranger-для-greenplum-6)

Основание — [реестр исходников](RANGER-2.9.0-INVENTORY.tsv), [карта классов](CLASS-MAP.md) и [ограничения порта](OMISSIONS.md). В реестре проекта 72 Java-файла с ролью `test-java`. Проверены SHA-256 всех 72 файлов. В 67 классах объявлены 424 метода с `@Test`. Пять файлов не объявляют тестов. Объём ограничен реестром проекта.

Каждый исходный метод учтён один раз. Он может читать десятки примеров из JSON. Перед переносом проверьте, какие из этих примеров уже есть в сравнении C++ с Java. В [сводке по классам](#сводка-по-67-классам-с-тестовыми-методами) отдельно учтены 12 методов, чьи данные уже используются, и 331 отложенный метод.

## Как отбирались тесты

Берём проверку ACCESS по готовому снимку и вспомогательные алгоритмы, которые использует `sdp_authz`. Из тестов других сервисов переносим применимую семантику на ресурсы GP6. Хранение и получение снимка, Java REST, конфигурация плагина, отдельный интерфейс ACL и применение масок и фильтров в SQL в эту оценку не входят. Для исключённых возможностей нужны отдельные проверки поведения, принятого в порте.

| Группа | Методов |
|---|---:|
| [Решения по политикам](#решения-по-политикам) | 20 |
| [Действия, IP, время и условия на теги](#действия-ip-время-и-условия-на-теги) | 45 |
| [Сопоставление ресурсов](#сопоставление-ресурсов) | 9 |
| [Иерархии ресурсов и виды прав](#иерархии-ресурсов-и-виды-прав) | 4 |
| [Назначения тегов и зоны](#назначения-тегов-и-зоны) | 3 |
| **Итого** | **81** |

## Что входит в оценку

### Решения по политикам

Переносим правила, исходные запросы и ожидаемые результаты на ресурсы Greenplum. В 20 исходных методах есть 279 записей в массивах `tests`. Часть запросов относится к другим продуктам. Проверяем роли, владельца, приоритеты, совместные права, условия, теги и зоны. Для аудита оставляем только признак `isAudited`.

**[TestPolicyEngine](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java)** · 20

- [`testPolicyEngine_hdfsForZones()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L211)
- [`testPolicyEngine_hive_with_partial_resource_policies()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L218)
- [`testPolicyEngine_hive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L225)
- [`testPolicyEngine_hiveForTag()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L267)
- [`testPolicyEngine_conditions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L302)
- [`testPolicyEngine_hiveForTag_filebased()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L330)
- [`testPolicyEngine_hiveForShowDatabases()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L337)
- [`testPolicyEngine_descendant_tags()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L344)
- [`testPolicyEngine_owner()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L372)
- [`testPolicyEngine_temporary()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L378)
- [`testPolicyEngine_policylevel_conditions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L397)
- [`testPolicyEngine_with_roles()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L404)
- [`testPolicyEngine_with_owner()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L411)
- [`testPolicyEngine_auditExcludeUsersGroupsRoles()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L425)
- [`testPolicyEngine_PolicyPriority()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L432)
- [`testPolicyEngine_descendantTagsDeny()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L453)
- [`testPolicyEngine_auditFilterHive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L461)
- [`testPolicyEngin_markerAccessTypes()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L489)
- [`testResourceHierarchyTags()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L510)
- [`testMultipleAccessAuthorization()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L517)

### Действия, IP, время и условия на теги

Проверяем совпадение, отсутствие значения, регистр, шаблоны, расписания и условия на теги. В `RangerActionListMatcherTest` внешние имена операций служат входными строками для сопоставления.

**[RangerActionMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java)** · 5

- [`testNullOrEmptyConditionMatchesAll()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java#L36)
- [`testWildcardMatchesAll()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java#L49)
- [`testNoRequestActionDoesNotMatchWhenActionsSpecified()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java#L58)
- [`testExactMatchCaseInsensitive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java#L67)
- [`testTrailingWildcardPrefixMatchCaseInsensitive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java#L76)

**[RangerActionListMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java)** · 20

- [`testNullActionsMatchAll()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L33)
- [`testEmptyActionsMatchAll()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L43)
- [`testUniversalWildcard()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L52)
- [`testBareWildcardWithSpaces()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L62)
- [`testExactMatchCaseInsensitive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L71)
- [`testMultipleExactActions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L82)
- [`testSinglePrefixWildcard()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L94)
- [`testMultiplePrefixWildcards()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L105)
- [`testMixedExactAndPrefix()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L118)
- [`testPrefixOptimizationRedundantPrefixes()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L132)
- [`testPrefixOptimizationNonRedundant()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L148)
- [`testDuplicatePrefixes()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L159)
- [`testBlankRequestActionDoesNotMatchWhenActionsSpecified()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L169)
- [`testBlankRequestActionStillMatchesWhenNoActionsSpecified()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L180)
- [`testBlankEntriesInActionsIgnored()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L191)
- [`testAllBlankActionsMatchAll()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L200)
- [`testPrefixWildcardCaseInsensitive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L211)
- [`testWildcardAmongOtherActions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L220)
- [`testSingleCharacterPrefix()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L231)
- [`testAllOzoneS3Actions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java#L241)

**[RangerIpMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java)** · 6

- [`testUnexpected()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java#L49)
- [`test_isWildcardMatched()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java#L74)
- [`test_isExactlyMatched()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java#L96)
- [`test_extractIp()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java#L109)
- [`test_digestIp()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java#L122)
- [`test_integration()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java#L148)

**[RangerTimeOfDayMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java)** · 8

- [`test_patterMatching_happyPath()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L45)
- [`test_patterMatching_unexpectedMatches()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L57)
- [`test_patterMatching_misMatches()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L67)
- [`test_patterMatching_happyPath_groups()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L92)
- [`test_ExtractDuration_happyPath()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L124)
- [`test_durationsMatched()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L150)
- [`test_end2end_happyPath()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L181)
- [`test_end2end_happyPath_12_oClock()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java#L227)

**[TestRangerValidityScheduleConditionEvaluator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/TestRangerValidityScheduleConditionEvaluator.java)** · 4

- [`testBothStartAndEndTime()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/TestRangerValidityScheduleConditionEvaluator.java#L52)
- [`testOnlyStartTime()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/TestRangerValidityScheduleConditionEvaluator.java#L68)
- [`testOnlyEndTime()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/TestRangerValidityScheduleConditionEvaluator.java#L84)
- [`testMultipleSchedules()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/TestRangerValidityScheduleConditionEvaluator.java#L100)

**[RangerCustomConditionMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerCustomConditionMatcherTest.java)** · 2

- [`testRangerAnyOfExpectedTagsPresentConditionEvaluator()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerCustomConditionMatcherTest.java#L113)
- [`testRangerTagsNotPresentConditionEvaluator()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerCustomConditionMatcherTest.java#L154)

### Сопоставление ресурсов

Оставляем типы сопоставления, которые реализует движок. Правила путей и URL проверяем как параметры сопоставления строк из `serviceDef`.

**[RangerAbstractResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerAbstractResourceMatcherTest.java)** · 1

- [`test_isAllPossibleValues()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerAbstractResourceMatcherTest.java#L34)

**[RangerDefaultResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerDefaultResourceMatcherTest.java)** · 2

- [`testIsMatch()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerDefaultResourceMatcherTest.java#L114)
- [`testIsPrefixMatch()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerDefaultResourceMatcherTest.java#L136)

**[RangerPathResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerPathResourceMatcherTest.java)** · 3

- [`testIsMatch()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerPathResourceMatcherTest.java#L151)
- [`testIsMatchForSelfOrChildScope()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerPathResourceMatcherTest.java#L169)
- [`testIsMatchForSelfOrPrefixScope()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerPathResourceMatcherTest.java#L187)

**[RangerURLResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerURLResourceMatcherTest.java)** · 2

- [`testIsMatch()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerURLResourceMatcherTest.java#L111)
- [`testIsPrefixMatch()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerURLResourceMatcherTest.java#L129)

**[TestDefaultPolicyResourceMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcher.java)** · 1

- [`testDefaultPolicyResourceMatcher_ResourceSpecific()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcher.java#L107)

### Иерархии ресурсов и виды прав

Из тестов схемы сервиса учитываем разрешённые иерархии, нормализацию прав и маркеры. Валидация административных форм в этот объём не входит.

**[TestRangerServiceDefHelper](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerServiceDefHelper.java)** · 2

- [`test_getResourceHierarchies()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerServiceDefHelper.java#L59)
- [`test_getResourceHierarchies_with_leaf_specification()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerServiceDefHelper.java#L237)

**[ServiceDefUtilTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/ServiceDefUtilTest.java)** · 2

- [`testNormalizeAccessTypeDefs()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/ServiceDefUtilTest.java#L277)
- [`testAccessTypeMarkers()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/ServiceDefUtilTest.java#L319)

### Назначения тегов и зоны

Передаём готовые назначения и зоны в снимке. Проверяем сопоставление тегов и выбор зоны.

**[TestTagEnricher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/contextenricher/TestTagEnricher.java)** · 2

- [`testRangerTagsForEvalSort()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/contextenricher/TestTagEnricher.java#L70)
- [`testTagEnricher_hive()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/contextenricher/TestTagEnricher.java#L91)

**[TestRangerSecurityZoneMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestRangerSecurityZoneMatcher.java)** · 1

- [`testZoneMatcher()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestRangerSecurityZoneMatcher.java#L39)

## Данные, которые уже используются в C++ и Java

Для 12 методов уже используются соответствующие файлы или их проекции. Сюда входят [три набора политик и шесть проверок сопоставления](../test/pdp/java/GreenplumParity.java#L349-L458) и [три набора расписаний](../test/pdp/java/ScheduleParity.java#L88-L105). Это не гарантирует, что перенесены все исходные утверждения JUnit.

**[TestPolicyEngine](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java)**

- [`testPolicyEngine_superUserGroups()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L418)
- [`testPolicyEngine_superUserAccess()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L439)
- [`testPolicyEngin_policyWithAdditionalResources()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L482)
- [`testValiditySchedulerInvalid()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L845)
- [`testValiditySchedulerValid()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L852)
- [`testValiditySchedulerApplicable()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L859)

**[TestDefaultPolicyResourceMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcher.java)**

- [`testDefaultPolicyResourceMatcher()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcher.java#L93)
- [`testDefaultPolicyResourceMatcherQuoted()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcher.java#L100)

**[TestResourceMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestResourceMatcher.java)**

- [`testResourceMatcher_default()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestResourceMatcher.java#L66)
- [`testResourceMatcher_path()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestResourceMatcher.java#L73)
- [`testResourceMatcher_dynamic()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestResourceMatcher.java#L80)
- [`testResourceMatcher_wildcards_as_delimiters()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestResourceMatcher.java#L87)

## Какие методы TestPolicyEngine отложены

**Специфика другого сервиса или отдельный набор, отложенный за пределы первого этапа**

- [`testPolicyEngine_hdfs_resourcespec()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L177)
- [`testPolicyEngine_hdfs()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L184)
- [`testPolicyEngine_hdfs_allaudit()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L191)
- [`testPolicyEngine_hdfs_noaudit()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L198)
- [`testPolicyEngine_hdfsForTag()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L205)
- [`testPolicyEngine_hbase()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L274)
- [`testPolicyEngine_hbase_with_multiple_matching_policies()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L281)
- [`testPolicyEngine_hbase_namespace()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L288)
- [`testPolicyEngine_hbaseForTag_filebased()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L295)
- [`testPolicyEngine_atlas()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L390)
- [`testPolicyEngine_auditFilterHdfs()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L446)
- [`testPolicyEngine_aws()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L468)
- [`testAnyResourceAccess_Kafka()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L496)
- [`testAnyResourceAccess_S3()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L503)

**Дельты**

- [`testPolicyEngine_hive_incremental_add()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L232)
- [`testPolicyEngine_hive_incremental_delete()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L239)
- [`testPolicyEngine_hive_incremental_update()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L246)
- [`testPolicyEngine_hdfs_incremental_update()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L253)
- [`testPolicyEngine_hdfs_incremental_update_for_wildcard_evaluators()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L260)

**Совместный доступ к колонкам Hive**

- [`testPolicyEngine_hive_mutex_conditions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L309)

**Отдельный API resourceAccessInfo**

- [`testPolicyEngine_resourceAccessInfo()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L316)

**Геолокация**

- [`testPolicyEngine_geo()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L323)

**Маски и фильтры строк**

- [`testPolicyEngine_hiveMasking()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L351)
- [`testPolicyEngine_hiveMaskingWithReqExpressions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L358)
- [`testPolicyEngine_hiveTagMasking()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L365)

**Выражения в ресурсах**

- [`testPolicyEngine_resourceWithReqExpressions()`](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java#L475)

## Сводка по 67 классам с тестовыми методами

Колонка «Данные» отмечает отдельно учтённые наборы исходных примеров. Отложенные проверки можно пересмотреть при расширении требований.

| Класс | Всего | В план | Данные | Отложено | Что отложено |
|---|---:|---:|---:|---:|---|
| [TestEmbeddedResourcePolicySource](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/admin/client/TestEmbeddedResourcePolicySource.java) | 5 | 0 | 0 | 5 | Загрузка из ресурсов Java |
| [TestLocalFolderPolicySource](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/admin/client/TestLocalFolderPolicySource.java) | 5 | 0 | 0 | 5 | Загрузка с диска |
| [TestStringUtil](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/authorization/utils/TestStringUtil.java) | 6 | 0 | 0 | 6 | Утилиты и внутренний формат Java |
| [TestBaseClient](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/client/TestBaseClient.java) | 18 | 0 | 0 | 18 | Клиент Java |
| [RangerActionMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerActionMatcherTest.java) | 5 | 5 | 0 | 0 | — |
| [RangerCustomConditionMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerCustomConditionMatcherTest.java) | 3 | 2 | 0 | 1 | Исполнение скрипта |
| [RangerIpMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerIpMatcherTest.java) | 6 | 6 | 0 | 0 | — |
| [RangerRequestScriptEvaluatorTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerRequestScriptEvaluatorTest.java) | 8 | 0 | 0 | 8 | Исполнение скриптов |
| [RangerTimeOfDayMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/RangerTimeOfDayMatcherTest.java) | 8 | 8 | 0 | 0 | — |
| [TestRangerValidityScheduleConditionEvaluator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/conditionevaluator/TestRangerValidityScheduleConditionEvaluator.java) | 4 | 4 | 0 | 0 | — |
| [TestTagEnricher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/contextenricher/TestTagEnricher.java) | 2 | 2 | 0 | 0 | — |
| [TestValidationErrorCode](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/errors/TestValidationErrorCode.java) | 3 | 0 | 0 | 3 | Ошибки административной валидации |
| [TestRangerPolicy](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/TestRangerPolicy.java) | 4 | 0 | 0 | 4 | Сеттеры Java |
| [TestRangerPolicyResourceSignature](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/TestRangerPolicyResourceSignature.java) | 9 | 0 | 0 | 9 | Подпись ресурсов |
| [TestRangerService](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/TestRangerService.java) | 1 | 0 | 0 | 1 | Модель сервиса Java |
| [RangerSecurityZoneValidatorTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/RangerSecurityZoneValidatorTest.java) | 23 | 0 | 0 | 23 | Валидация в Ranger Admin |
| [TestDirectedGraph](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestDirectedGraph.java) | 1 | 0 | 0 | 1 | Валидация в Ranger Admin |
| [TestRangerPolicyValidator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerPolicyValidator.java) | 20 | 0 | 0 | 20 | Валидация в Ranger Admin |
| [TestRangerServiceDefHelper](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerServiceDefHelper.java) | 9 | 2 | 0 | 7 | Валидация графа, кеш и RRN |
| [TestRangerServiceDefValidator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerServiceDefValidator.java) | 19 | 0 | 0 | 19 | Валидация в Ranger Admin |
| [TestRangerServiceValidator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerServiceValidator.java) | 13 | 0 | 0 | 13 | Валидация в Ranger Admin |
| [TestRangerValidator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/model/validation/TestRangerValidator.java) | 19 | 0 | 0 | 19 | Валидация в Ranger Admin |
| [TestCacheMap](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestCacheMap.java) | 1 | 0 | 0 | 1 | Внутренняя структура Java |
| [TestPathResourceTrie](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPathResourceTrie.java) | 3 | 0 | 0 | 3 | Индекс trie |
| [TestPolicyACLs](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyACLs.java) | 4 | 0 | 0 | 4 | Отдельный интерфейс ACL |
| [TestPolicyEngine](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngine.java) | 52 | 20 | 6 | 26 | См. разбор выше |
| [TestPolicyEngineComparison](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngineComparison.java) | 1 | 0 | 0 | 1 | Сравнение версий движка |
| [TestPolicyEngineForDeltas](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyEngineForDeltas.java) | 1 | 0 | 0 | 1 | Дельты |
| [TestPolicyRefresher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestPolicyRefresher.java) | 13 | 0 | 0 | 13 | Фоновое обновление |
| [TestRangerAuthContext](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestRangerAuthContext.java) | 1 | 0 | 0 | 1 | Жизненный цикл контекста плагина |
| [TestRangerPluginCapability](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestRangerPluginCapability.java) | 1 | 0 | 0 | 1 | Возможности плагина |
| [TestRangerRESTClientDeadlock](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestRangerRESTClientDeadlock.java) | 3 | 0 | 0 | 3 | HTTP-клиент |
| [TestRangerSecurityZoneMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyengine/TestRangerSecurityZoneMatcher.java) | 1 | 1 | 0 | 0 | — |
| [TestInlinePolicyEvaluator](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/policyevaluator/TestInlinePolicyEvaluator.java) | 1 | 0 | 0 | 1 | Встроенные политики Ozone |
| [RangerAbstractResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerAbstractResourceMatcherTest.java) | 1 | 1 | 0 | 0 | — |
| [RangerDefaultResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerDefaultResourceMatcherTest.java) | 2 | 2 | 0 | 0 | — |
| [RangerPathResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerPathResourceMatcherTest.java) | 3 | 3 | 0 | 0 | — |
| [RangerURLResourceMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/RangerURLResourceMatcherTest.java) | 2 | 2 | 0 | 0 | — |
| [TestDefaultPolicyResourceMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcher.java) | 3 | 1 | 2 | 0 | — |
| [TestDefaultPolicyResourceMatcherForPolicy](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestDefaultPolicyResourceMatcherForPolicy.java) | 3 | 0 | 0 | 3 | Сопоставление политики с другой политикой |
| [TestResourceMatcher](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/resourcematcher/TestResourceMatcher.java) | 4 | 0 | 4 | 0 | — |
| [TestRangerBasePlugin](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/service/TestRangerBasePlugin.java) | 1 | 0 | 0 | 1 | Обвязка Java-плагина |
| [TestRangerBasePluginRaceCondition](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/service/TestRangerBasePluginRaceCondition.java) | 1 | 0 | 0 | 1 | Потоки Java-плагина |
| [MacroProcessorTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/MacroProcessorTest.java) | 1 | 0 | 0 | 1 | Макросы Java |
| [PasswordUtilsTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/PasswordUtilsTest.java) | 15 | 0 | 0 | 15 | Утилиты паролей Java |
| [RangerActionListMatcherTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerActionListMatcherTest.java) | 20 | 20 | 0 | 0 | — |
| [RangerRequestExprResolverTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerRequestExprResolverTest.java) | 1 | 0 | 0 | 1 | Выполнение выражений |
| [RangerTimeRangeCheckerTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/RangerTimeRangeCheckerTest.java) | 9 | 0 | 0 | 9 | Отдельный Java-класс проверки диапазонов времени |
| [ServiceDefUtilTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/ServiceDefUtilTest.java) | 7 | 2 | 0 | 5 | Подключение источника UserStore |
| [TestRangerDefaultHostnameVerifier](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/TestRangerDefaultHostnameVerifier.java) | 5 | 0 | 0 | 5 | HTTP-клиент |
| [TestRangerRESTClient](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/TestRangerRESTClient.java) | 2 | 0 | 0 | 2 | HTTP-клиент |
| [TestServiceTags](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/agents-common/src/test/java/org/apache/ranger/plugin/util/TestServiceTags.java) | 9 | 0 | 0 | 9 | Дедупликация при подготовке ServiceTags |
| [TestAuthorizerFactory](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-api/src/test/java/org/apache/ranger/authz/api/TestAuthorizerFactory.java) | 4 | 0 | 0 | 4 | Java API |
| [TestAuthzApiErrorCode](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-api/src/test/java/org/apache/ranger/authz/api/TestAuthzApiErrorCode.java) | 1 | 0 | 0 | 1 | Java API |
| [TestAuthzException](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-api/src/test/java/org/apache/ranger/authz/api/TestAuthzException.java) | 1 | 0 | 0 | 1 | Java API |
| [TestRangerResourceNameParser](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-api/src/test/java/org/apache/ranger/authz/util/TestRangerResourceNameParser.java) | 10 | 0 | 0 | 10 | Java API |
| [TestEmbeddedAuthorizer](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-embedded/src/test/java/org/apache/ranger/authz/embedded/TestEmbeddedAuthorizer.java) | 5 | 0 | 0 | 5 | Встроенная обвязка Hive и S3 |
| [TestRangerAuthzConfig](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-embedded/src/test/java/org/apache/ranger/authz/embedded/TestRangerAuthzConfig.java) | 7 | 0 | 0 | 7 | Конфигурация Java |
| [TestRemoteAuthorizer](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/authz-remote/src/test/java/org/apache/ranger/authz/remote/TestRemoteAuthorizer.java) | 8 | 0 | 0 | 8 | Удалённый Java-клиент |
| [RangerPdpStatsTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/RangerPdpStatsTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| [RangerPdpStatusServletTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/RangerPdpStatusServletTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| [RangerPdpConfigTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/config/RangerPdpConfigTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| [RangerPdpRESTTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/rest/RangerPdpRESTTest.java) | 12 | 0 | 0 | 12 | Сервер PDP |
| [HttpHeaderAuthNHandlerTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/security/HttpHeaderAuthNHandlerTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| [KerberosAuthHandlerTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/security/KerberosAuthHandlerTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| [RangerPdpAuthNFilterTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/security/RangerPdpAuthNFilterTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| [RangerPdpRequestContextFilterTest](https://github.com/apache/ranger/blob/0aad6958efb0bd40b1fcac28a7cab2837e80e20e/pdp/src/test/java/org/apache/ranger/pdp/security/RangerPdpRequestContextFilterTest.java) | 2 | 0 | 0 | 2 | Сервер PDP |
| **Итого** | **424** | **81** | **12** | **331** | |
