# regexp2 runner used by Ranger name mapping

The five Go source files in this directory come from Doug Clark's `github.com/dlclark/regexp2` v1.11.4. The upstream files total 62,698 bytes and 2,663 lines. The original MIT license and third-party attributions accompany the files. [Upstream release](https://github.com/dlclark/regexp2/tree/v1.11.4) · [License](LICENSE) · [Attributions](ATTRIB)

`regexp.go` adds the optional `CaseInsensitiveBackref` callback. `runner.go` calls it when the regex interpreter reaches a forward, case-insensitive reference to a captured group. The callback can indicate a mismatch, advance the input or report a Java-style operation error. With a nil callback the runner uses the original comparison.

`fastclock.go` measures each new deadline from monotonic time. The background counter can stop between searches. Computing a new deadline from its last tick could consume part or all of the timeout before the next match started. Checks inside the interpreter use the existing atomic counter.

Name mapping also uses the optional `SetLookbehindEnds` registration. A generated empty capture marks the required end of the forward lookbehind body. Its reference compares the current input position and commits the body's capture offsets when it succeeds. The offsets survive failed alternatives and search candidates, and reset for each new search. Registered engines visit every candidate so a prefix optimization cannot skip a capture with an observable later reference. Engines without registered groups keep the upstream search behavior.

For the UTF-16 name-mapping interpreter, a nonzero UTF16SurrogateBase enables the JDK StartS rule. After a failed search candidate the scanner skips a complete surrogate pair. After an empty match the next search starts one unit later. UTF-16 units use a private one-to-one encoding so the upstream syntax tables can distinguish high and low surrogate ranges.

When `JavaPreviousMatchEnd` is enabled, a search after an empty match has two positions. Scanning resumes one position later and the Java `\G` anchor stays at the end of the previous match. The default keeps the original regexp2 behavior.

`SetLookbehindWindows` registers JDK lookbehind markers whose signed maximum width wrapped below zero. In a right-to-left step the marker reference bounds the distance using UTF-16 units in the code points following the saved endpoint. The forward body uses the same marker to test its endpoint and retain captures.

When the parser supplies `JavaGraphemeEnd`, the Boundary instruction implements JDK `\b{g}` and Nonboundary records the end of an independent submatch. This position survives backtracking and feeds the next grapheme check. Word boundaries in the same pattern compile to explicit assertions. The runner resets both the position and its cached cluster end on each search. `JavaMinSearch` limits candidate positions using the minimum remaining length of the JDK pattern.

The parser, bytecode, prefix search and character classes come from the original pinned `github.com/dlclark/regexp2/syntax` package. The Go implementation of the Java comparison and the JDK tables live in the parent directory. Other dependencies, including Goja, continue to import the upstream regexp2 package.

`UPSTREAM.sha256` records the hashes of the original five source files and the two notices. Verify these against the downloaded upstream module with the project's Go container:

```sh
docker compose run --rm dev sh -ec '
  go mod download github.com/dlclark/regexp2@v1.11.4
  cd /go/pkg/mod/github.com/dlclark/regexp2@v1.11.4
  sha256sum -c /src/internal/requestprocessor/regexp2/UPSTREAM.sha256
'
```
