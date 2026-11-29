# Goja

The PDP builds Goja from the production sources of revision
`58d95d85e9949a7bad069058977368acf30c72dd` of
[dop251/goja](https://github.com/dop251/goja/tree/58d95d85e9949a7bad069058977368acf30c72dd).
The Go module version is `v0.0.0-20250630131328-58d95d85e994` and its
module checksum is `h1:aQYWswi+hRL2zJqGacdCZx32XjKYV8ApXFGntw79XAM=`.
The opt-in parser option `WithRhinoExpressionClosures` parses ordinary
`function (parameters) expression` policy functions into Goja's function
and return AST nodes. Source spans include all closing parentheses. The
standard parser, Function constructor and Goja runtime grammar keep their
ordinary defaults. No additional interpreter or runtime dependency is used.

`WithRhinoForEach` marks value-enumeration in the Goja AST. Its compiler
reuses loop control and assignment bytecode. The VM takes a fresh snapshot of
enumerable own keys at each prototype and reads the value at assignment time.
`EnableRhinoIteration` initializes the JS termination sentinel on the Ranger
runtime. A standard Goja parser/runtime keeps its original grammar and globals.
The implementation was written for this port from the pinned release's
observable behavior. [Rhino provenance and differential tests](../../../testdata/greenplum/requestscripts/foreach-controls.md)

`Object.SetRhinoValueEnumerator` grants lazy legacy value enumeration to one
explicit host facade. Its private slot is collected with the object and is not
a JavaScript property. The Ranger host registers only `ctx.getUserGroups()`.
`NewRhinoOpaqueHost` represents observed Java members without invoking Java.
Reference comparison, truthiness and the supplied `typeof` behavior are
available. Property inspection, coercion and invocation use the host's rejection
callback. Other Java facades retain their existing guard. A standard runtime
does not opt in. [Pinned Java controls](../../../oracle/experiments/group-enumeration/README.md)

`EnableRhinoKeyEnumeration` separately grants for-in names to that same facade
without reading member values. Ranger's checker identifies only its user-group
container and annotates its for-in/for-of AST nodes with `RhinoSharedScope`.
The compiler reuses the legacy for-each lexical scope for this checked source.
Other loops and standard Goja keep their original scopes. A private for-of frame
uses the group's already wrapped String/null elements. It never consults the
facade's Array.prototype iterator or exposes a new script-visible protocol.
[429 actual Ranger HTTP controls](../../../testdata/greenplum/requestscripts/group-ordinary/README.md)

`NewRhinoGroupArray` supplies a fixed-length read-only array of boxed strings
and nulls to the Ranger group binding. Its wrapper and script-scope binding
use separate views for the observable Rhino JSR-223 operator behavior. It
uses the existing JS enumeration and array methods. The implementation was
written for this port and checked against Rhino 1.9.1 NativeJavaArray and
the Ranger HTTP server. The SHA-256 of NativeJavaArray.java from the Rhino
source JAR is `3878a1e1b8a64881c2f48a6bb598ea7c7df18ff433899f0cec7664c9cb929174`.
[Public examples and reproduction](../../../testdata/greenplum/requestscripts/group-array-acceptance/README.md)

`RhinoGroupKeys` on a compiled policy and `EnableRhinoGroupKeys` on its
runtime preserve the Java grouping class at verified numeric and string
producers. A concatenation retains reference identity across assignments.
The intermediate groups follow Java key equality and insertion order. The
final map, ordinary ECMAScript equality and collections still use their JS
semantics. The default Goja runtime does not tag keys. The host provides
numeric read and constant sites for proven acyclic function locals. This
models live-on-entry and forward definition flow in Rhino 1.9.1
`org.mozilla.javascript.optimizer.Block` (source SHA-256
`4d6984544c4958a7a0c7b0ca8b97fa9fe1d87a89f3f028c49560f3f144764761`).
The port diagnoses duplicate keys of unknown class and a `String.raw` Java StringBuilder used
as a group key. [Policy cases and remaining boundaries](../../../testdata/greenplum/requestscripts/group-key-origins.md)

The Go module manifest, production dependencies inside the module, and the
upstream copyright notices in the Go sources are included. The distribution
includes the MIT license and the Lucene and V8 notices for `ftoa`.

`direct-eval.patch` adds an optional Goja runtime hook and a checked AST
on direct eval call sites. Goja still owns the compiler, lexical environments
and JavaScript execution. The default runtime parses the supplied JavaScript
normally. The Go PDP disables the built-in eval for policy programs at
publication and execution. It installs a request-local denial guard and a
guarded global property. The parser never attaches checked eval metadata
itself. A different host can install an additional resolver for
an annotated call whose input arrives at runtime. The resolver checks that
caller's lexical bindings, passes its AST to the same native Goja compiler,
and can inspect the resulting value before it reaches the calling program.
The checked instruction retains the call's argument count. Goja evaluates
each operand in order and uses the first value as the input to direct eval.
The resolver runs only when the runtime's eval guard is installed.

The optional parser callback `WithRecoveryTokens` exposes the tokens skipped
when recovering from a syntax error. The PDP uses their types, decoded values
and source offsets to identify eval references in malformed policy scripts.
The default parser and VM keep their upstream behavior when these hooks are
unset.

Ranger scripts opt in to Rhino's script completion semantics through the
validated program AST. The compiler records the result of each executed
expression statement, including statements inside finally blocks. An empty
branch keeps the prior result. Functions retain Goja's normal return semantics.
The outer Ranger script begins with the null result of Ranger's safety preamble.

For Ranger's outer scripts the checker marks the AST with `GlobalBindings`
and the host calls `EnableJSR223Bindings` on the request VM. The compiler
implements Rhino's top-level declaration rules and the VM retains the declared
names across fragments in that scope. Reading a declared global converts a
Java String wrapper to its native string and an undefined value to the string
`"undefined"`. A private weak map associates each wrapper with its value.
The wrapper can retain opaque Go reference evidence for comparisons. Temporary
getter results release this evidence with the wrapper.
In this opt-in mode a missing identifier raises Rhino's quoted ReferenceError,
including before argument evaluation when the identifier is a callee. Go can
inspect the missing binding without invoking script-defined error getters.
Function-local bindings retain their normal values. For a failing script-level
const declaration the VM runs intervening finally blocks and skips JavaScript
catch handlers, matching the observed Java exception boundary.

`SetJSONParseStringCodec` lets the host project string tokens reversibly
across Go's UTF-8 JSON decoder. The PDP uses it for JS strings and property
names containing unpaired UTF-16 code units. The native JSON parser builds
the values, reports syntax errors and invokes the reviver. Passing a nil
codec restores Goja's upstream decoding behavior.

`upstream.sha256` lists every copied file before patching. To reproduce the
comparison offline, run `sh scripts/verify-goja.sh /path/to/goja-module`
from the project directory. The image build reads these vendored sources.
