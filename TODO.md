# TODO

## Сессионная cookie Ranger Admin

- [ ] После успешного входа по Kerberos сохранять сессионную cookie Ranger Admin и использовать её при следующих загрузках политик. Имя по умолчанию — `RANGERADMINSESSIONID`.

В Ranger 2.9.0 [RangerAdminRESTClient](https://github.com/apache/ranger/blob/release-ranger-2.9.0/agents-common/src/main/java/org/apache/ranger/admin/client/RangerAdminRESTClient.java#L994-L1026) сохраняет cookie, а [RangerRESTClient](https://github.com/apache/ranger/blob/release-ranger-2.9.0/agents-common/src/main/java/org/apache/ranger/plugin/util/RangerRESTClient.java#L856-L866) передаёт её при следующем запросе. В [нашем HTTP-клиенте](src/fetch.c) проверять наличие сессии до вызова `gp_keytab_select()`.

### Критерии приёмки для сессии

- Хранить cookie только в памяти bgworker, исключить её из логов и передавать только по HTTPS тому же Ranger Admin. При смене principal или замене keytab сбрасывать сессию и соединение.
- Пока Ranger принимает cookie, обрабатывать `200` и штатный `304` без нового SPNEGO-токена и обращений к KDC. При получении новой cookie обновлять сохранённую. Без cookie и без отправленного токена отклонять ответ.
- При `401` сбрасывать cookie и повторно входить по Kerberos. При `403` сохранять запрет доступа. После ошибки обновления возвращать `DENY` до публикации полного снимка.
- На тестовом Ranger проверить загрузку политик с действующей cookie после истечения обоих билетов, переподключение по HTTPS и повторный вход после истечения сессии. Сверить число запросов по журналу KDC.
