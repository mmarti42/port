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

`SetRhinoContextObject` selects the request's Java context facade for the
missing-method error text observed with Rhino. The call still evaluates its
arguments before raising TypeError. An ordinary Goja runtime keeps its own
missing-member error. [Greenplum policy inputs](../../../testdata/greenplum/requestscripts/ctx-missing.json)

The host marks an ordinary JavaScript method with `AcceptsHostString` after
checking how its body consumes a Java String argument. At a call marked
`CheckHostStringMethod`, the VM resolves the receiver, method and argument
in their usual order. For a Java String wrapper passed to a local object it
checks the compiled identity of the function currently stored in the property.
A replaced method can receive the wrapper only if its own body passed the same
check. The parser never supplies these annotations. [Greenplum policies and Java HTTP observations](../../../testdata/greenplum/requestscripts/local-js-methods/README.md)

`WithRhinoForEach` marks value-enumeration in the Goja AST. Its compiler
reuses loop control and assignment bytecode. The VM takes a fresh snapshot of
enumerable own keys at each prototype and reads the value at assignment time.
`EnableRhinoIteration` initializes the JS termination sentinel on the Ranger
runtime. A standard Goja parser/runtime keeps its original grammar and globals.
The implementation was written for this port from the pinned release's
observable behavior. [Rhino provenance and differential tests](../../../testdata/greenplum/requestscripts/foreach-controls.md)

`Object.SetRhinoValueEnumerator` grants lazy legacy value enumeration to one
explicit host facade. Its private slot is collected with the object and is not
a JavaScript property. The Ranger host registers group and role sets and three
getter method references. Their JSR-223 method wrappers enumerate zero values.
`SetRhinoStringEnumeration` installs the host's lazy member table when a tagged
Java String first becomes a loop source. It models 58 observable names for the
pinned JDK and Rhino. The byte-array bean getter yields a fresh opaque value,
and method and class identities are shared per Java class within one context.
`NewRhinoOpaqueHost` represents observed Java members without invoking Java.
Reference comparison, truthiness and the supplied `typeof` behavior are
available. `SetRhinoOpaqueAccess` supplies constant coercion text, a host
reader for specific properties and an optional native call handler. Unmodeled
operations use the rejection callback. The group Set receiver is checked
against the observed method identity before a native call can receive it.
The standard runtime has no such facades. [Pinned Java controls](../../../oracle/experiments/group-enumeration/README.md)

`EnableRhinoKeyEnumeration` separately grants for-in names to a registered
facade without reading member values. Ranger's checker identifies its user-group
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
final Map and Set retain the identity of a String.raw builder key. The
default Goja runtime keeps its original key comparison. JS scalar equality
still compares string contents in both modes. The host supplies proven numeric
read and literal sites, taking account of Rhino activation, constant branches
and the order of definitions in straight-line code and counted loops.
Unclassified repeated numeric keys retain their diagnostic.

The reference is Rhino 1.9.1. Its optimizer/Block.java SHA-256 is
`4d6984544c4958a7a0c7b0ca8b97fa9fe1d87a89f3f028c49560f3f144764761`.
optimizer/Optimizer.java checks activation before allocating numeric locals
(`e18b33f730d22e56df0a8d922dd86e81ed560327ff76bec1234692967362a0f7`).
IRFactory.java lowers branches and loops
(`ac76eda9a7ad1de928a4a380fd3af0e191dc8ff5ae3bbb7a8c1c31f92074958d`).
NativeString.java and Hashtable.java supply the builder and its key behavior
(`62790f9a1269a4db9b7ca579a45ffe973940250598e42cac0dab01863b273755`
and `bcaeefe43a094c87c1c221ff70c491bcfb6d30a324e9ac5ff769b2401b55a531`).
[Policy cases and remaining boundaries](../../../testdata/greenplum/requestscripts/group-key-origins.md)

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

`IsRhinoScriptArray` identifies native script arrays for the data-only array
printer. `MarkRhinoCollection` preserves the observed absence of `toSource`
on Java collections represented by a JS array facade.
`IsRhinoScriptObject` identifies unmarked ordinary objects for the data
printer. `GuardRhinoObjectSource` preserves the unsupported-intrinsic
diagnostic for other receivers that would inherit the new printer.

`Program.RhinoBindingDefaults` selects the assignment emitted by Rhino 1.9.1
for a destructuring initializer. `Parser.processDestructuringDefaults` checks
the current target before reading the property and evaluates its selected
operand again. Array declarations use numeric properties. For an array
parameter, `Parser.destructuringArray` instead reads one iterator value per
non-hole and checks the final result during close. [Policy cases and HTTP responses](../../../testdata/greenplum/requestscripts/binding-effects/README.md)

`upstream.sha256` lists every copied file before patching. To reproduce the
comparison offline, run `sh scripts/verify-goja.sh /path/to/goja-module`
from the project directory. The image build reads these vendored sources.
