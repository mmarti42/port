# Пакетная авторизация пар объектов Greenplum

Набор проверяет, как `POST /authz/v1/authorizeMulti` объединяет результаты и сохраняет порядок объектов. Источник — 27 отдельно выданных прав из 12 типов ресурсов тестового сервиса Greenplum. Генератор берёт для каждой политики одиночный запрос с подтверждённым ALLOW и проверяет, что пользователь и время совпадают у всех исходных запросов. Затем он строит все 729 упорядоченных пар, в том числе 27 пар с повторением того же объекта и права. [Исходные политики](../object-rights-http/isolated/policies.json) · [Генератор](../../../oracle/pdp/wire/GreenplumBatchGrants.java)

В каждой паре можно независимо заменить имя первого или второго объекта на соседнее имя без выданного права. Например, `database-grant-connect/table-grant-select/ALLOW-DENY` запрашивает CONNECT на разрешённой базе и SELECT на соседней таблице. В ответе Ranger возвращает общий PARTIAL, ALLOW по политике 7300 для первого элемента и DENY с ID −1 для второго.

| Первый объект | Второй объект | Решение Ranger | Число запросов |
| --- | --- | --- | ---: |
| ALLOW | ALLOW | ALLOW | 729 |
| ALLOW | DENY | PARTIAL | 729 |
| DENY | ALLOW | PARTIAL | 729 |
| DENY | DENY | DENY | 729 |

Все 2 916 ответов записаны с HTTP-сервера Apache Ranger 2.9.0. Генератор проверяет решение обоих элементов и ID и версию каждой выбранной политики. Go сравнивает HTTP-статус, Content-Type и весь JSON в двух фазах, что даёт 5 832 сравнения. [Запросы и полные ответы](http.json.gz) · [Именованные примеры](witnesses.json)

Из корня проекта узкий тест запускается в Docker

```sh
docker compose run --rm -e GP6_STRICT_ACCEPTANCE=1 dev go test -count=1 -v ./internal/pdprest -run '^TestGreenplumBatchGrants$'
```

Команда `docker compose --profile verification run --rm --build parity` заново собирает пары и отправляет их в настоящий Ranger.
