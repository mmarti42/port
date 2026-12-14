# Greenplum principal names in UTF-16

> Это описание происхождения данных. Команды для текущей ветки приведены в [инструкции по запуску тестов](../../../README.md).

Apache Ranger 2.9.0 runs these four sets through the original embedded authorizer, Jersey and Tomcat. Each JSON request body is stored as text so the original HTTP bytes reach Jackson. The 265 expected responses contain the decision and policy metadata or the complete permissions object. The native handler checks every response after installation and again after restoring its policy cache.

| File | Requests | What the fixture distinguishes |
| --- | ---: | --- |
| http.json | 161 | User names, explicit groups and roles, nested roles from the snapshot, literal private-use characters and a permissions response with 24 subject keys |
| mapped-http.json | 9 | A name-mapping capture that leaves an unpaired low surrogate beside a valid supplementary character |
| store-http.json | 32 | Exact email-to-user and user-to-group lookup through RangerUserStore |
| additional-http.json | 63 | Resource owner, superuser, supergroup, exact and wildcard resource patterns containing the user token |

The fixtures distinguish two unmatched high surrogates, one unmatched low surrogate, the Unicode replacement character, a supplementary scalar, and literal encodings of the temporary JSON projection marker. They contain only synthetic principals. Inspect the JSON escape sequences or the numeric UTF-16 units when reviewing a case. Displaying an unpaired code unit on a terminal can show a replacement glyph.

Run `docker compose run --rm dev go test ./internal/pdprest -run TestGreenplumUTF16PrincipalHTTP -v` and `docker compose run --rm --build parity` from the repository root. The latter starts a fresh Java authorizer for each file. An unsupported compound regex on an input that already contains an unpaired character or a literal unpaired unit in a policy-condition source produces a diagnostic. Ordinary JavaScript source can spell its string contents with a JavaScript Unicode escape.
