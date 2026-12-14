# TODO

## Сессионная cookie Ranger Admin

- [ ] После успешного входа по Kerberos сохранять сессионную cookie Ranger Admin и использовать её при следующих загрузках политик. Имя по умолчанию — `RANGERADMINSESSIONID`.

В Ranger 2.9.0 [RangerAdminRESTClient](https://github.com/apache/ranger/blob/release-ranger-2.9.0/agents-common/src/main/java/org/apache/ranger/admin/client/RangerAdminRESTClient.java#L994-L1026) сохраняет cookie, а [RangerRESTClient](https://github.com/apache/ranger/blob/release-ranger-2.9.0/agents-common/src/main/java/org/apache/ranger/plugin/util/RangerRESTClient.java#L856-L866) передаёт её при следующем запросе. В [нашем HTTP-клиенте](src/fetch.c) проверять наличие сессии до вызова `gp_keytab_select()`.

### Критерии приёмки для сессии

- Хранить cookie только в памяти bgworker, исключить её из логов и передавать только по HTTPS тому же Ranger Admin. При смене principal или замене keytab сбрасывать сессию и соединение.
- Пока Ranger принимает cookie, обрабатывать `200` и штатный `304` без нового SPNEGO-токена и обращений к KDC. При получении новой cookie обновлять сохранённую. Без cookie и без отправленного токена отклонять ответ.
- При `401` сбрасывать cookie и повторно входить по Kerberos. При `403` сохранять запрет доступа. После ошибки обновления возвращать `DENY` до публикации полного снимка.
- На тестовом Ranger проверить загрузку политик с действующей cookie после истечения обоих билетов, переподключение по HTTPS и повторный вход после истечения сессии. Сверить число запросов по журналу KDC.

## Преобразование double в строку по правилам JDK 17

- [ ] Реализовать в [java_value.cpp](src/ranger/java_value.cpp) форматирование по алгоритму [Double.toString()](https://github.com/openjdk/jdk17u/blob/master/src/java.base/share/classes/java/lang/Double.java#L300-L302) из JDK 17. Убрать зависимость от перегрузок `std::to_chars` для `double`, которых нет в libstdc++ из GCC 8.5.0.

При [подстановке токена](src/ranger/resource_matcher.cpp) строковое представление числа влияет на совпадение имени ресурса с политикой. Эталон — [FloatingDecimal в JDK 17](https://github.com/openjdk/jdk17u/blob/master/src/java.base/share/classes/jdk/internal/math/FloatingDecimal.java). Воспроизвести выбор значащих цифр, округление и переход между обычной и экспоненциальной записью. Для вычислений с большими целыми можно использовать уже подключённый Boost.Multiprecision.

### Критерии приёмки для чисел

- Собрать `sdp_authz.so` с GCC 8.5.0 и его штатной libstdc++ без JVM в процессе.
- Побайтово сравнить строки с JDK 17 для одинаковых битовых представлений `double`. Включить `0.0`, `-0.0`, поднормальные числа, границы `0.001` и `1e7`, `1e23`, соседние значения, максимальное конечное число, бесконечности, `NaN` и воспроизводимую случайную выборку.
- Проверить независимость от локали и совпадение решений с Java PDP для обоих режимов загрузки политик. Запустить [TokenParity](test/pdp/java/TokenParity.java) командой `RANGER_CPP_PARITY_SUITE=tokens ./test/run-native.sh --java`. Ожидается ноль расхождений.
