# Admin/cache email origins

`model.json` содержит 36 наблюдений оригинальных Gson/Jackson и StringUtil dedup, а также 72 восстановления через настоящий JsonUtils cache codec. Проверяются оба значения dedup, порядок outer/inner maps, null maps, Unicode и tree buckets.

`lifecycle.json` содержит восемь стадий настоящего Admin HTTP и 56 запросов. `java-lifecycle-false.json` и `java-lifecycle-true.json` закрепляют 112 полных ответов без mapper и с RegEx identity mapper. В стадиях есть v7–v12, 304 и 500, повторные permissions/subresources и authorizeMulti. Источник и момент публикации меняются через реальный RangerUserStoreRefresher, решение вычисляется настоящим embedded authorizer.

[verification.json](verification.json) закрепляет базовое дерево, версии эталона и SHA входов/ответов. `policies.json` взят без изменений из ранее проверенного HTTP-корпуса.

```sh
docker compose run --rm dev go test ./internal/model ./internal/policystore -run 'Test(JavaUserStoreReferenceOrigins|JavaAdminEmailOriginsAcrossRefresh)' -count=1 -v
docker compose -f oracle/experiments/http-string-identity/product-email/compose.yaml run --rm --build verifier
```

Семь профилей настоящего MultiSource воспроизводят 147 полных ответов. Для вручную поданного JSON и прежнего кеша без источника действует отдельная проверка неизвестного происхождения. [Публичные ответы, ограничения и команда запуска](../../../../oracle/experiments/http-string-identity/product-email/README.md)
