# regexp2 runner used by Ranger name mapping

The five Go source files in this directory come from Doug Clark's `github.com/dlclark/regexp2` v1.11.4. The upstream files total 62,698 bytes and 2,663 lines. The original MIT license and third-party attributions accompany the files. [Upstream release](https://github.com/dlclark/regexp2/tree/v1.11.4) · [License](LICENSE) · [Attributions](ATTRIB)

`regexp.go` adds the optional `CaseInsensitiveBackref` callback. `runner.go` calls it when the regex interpreter reaches a forward, case-insensitive reference to a captured group. The callback can indicate a mismatch, advance the input or report a Java-style operation error. With a nil callback the runner uses the original comparison. `match.go`, `fastclock.go` and `replace.go` retain their original contents.

The parser, bytecode, prefix search and character classes come from the original pinned `github.com/dlclark/regexp2/syntax` package. The Go implementation of the Java comparison and the JDK tables live in the parent directory. Other dependencies, including Goja, continue to import the upstream regexp2 package.

`UPSTREAM.sha256` records the hashes of the original five source files and the two notices. Verify these against the downloaded upstream module with the project's Go container:

```sh
docker compose run --rm dev sh -ec '
  go mod download github.com/dlclark/regexp2@v1.11.4
  cd /go/pkg/mod/github.com/dlclark/regexp2@v1.11.4
  sha256sum -c /src/internal/requestprocessor/regexp2/UPSTREAM.sha256
'
```
