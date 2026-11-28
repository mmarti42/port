# Goja

The PDP builds Goja from the production sources of revision
`58d95d85e9949a7bad069058977368acf30c72dd` of
[dop251/goja](https://github.com/dop251/goja/tree/58d95d85e9949a7bad069058977368acf30c72dd).
The Go module version is `v0.0.0-20250630131328-58d95d85e994` and its
module checksum is `h1:aQYWswi+hRL2zJqGacdCZx32XjKYV8ApXFGntw79XAM=`.
The Go module manifest, production dependencies inside the module, and the
upstream copyright notices in the Go sources are included. The distribution
includes the MIT license and the Lucene and V8 notices for `ftoa`.

`direct-eval.patch` adds an optional Goja runtime hook and a checked AST
on direct eval call sites. Goja still owns the compiler, lexical environments
and JavaScript execution. The default runtime parses the supplied JavaScript
normally. In the PDP the hook requires the validated AST for that call and
matching literal text. The parser never attaches this metadata itself.

`upstream.sha256` lists every copied file before patching. To reproduce the
comparison offline, run `sh scripts/verify-goja.sh /path/to/goja-module`
from the project directory. The image build reads these vendored sources.
