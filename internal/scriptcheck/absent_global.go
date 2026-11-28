package scriptcheck

import (
	"strings"
	"sync"

	"github.com/dop251/goja"
)

// IsAbsentGlobal identifies names absent from both engines and from Ranger's
// binding scope. A known but unimplemented binding must keep its diagnostic.
func IsAbsentGlobal(name string) bool {
	return !reservedGlobals()[name]
}

var reservedGlobals = sync.OnceValue(func() map[string]bool {
	names := make(map[string]bool)
	vm := goja.New()
	for obj := vm.GlobalObject(); obj != nil; obj = obj.Prototype() {
		for _, name := range obj.GetOwnPropertyNames() {
			names[name] = true
		}
	}
	// Additional globals on the pinned Rhino ScriptEngine, the Ranger Java
	// Bindings, its safe prelude, and external package/module entry points.
	const reserved = `Call CallSite Continuation InternalError Iterator JavaAdapter JavaException
	JavaImporter Packages Script StopIteration With com edu getClass global isXMLName
	java javax net org print toSource uneval __defineGetter__ __defineSetter__ __lookupGetter__ __lookupSetter__
	ctx _ctx _ctx_json REQ RES TAG TAGNAMES TAGS UGA UG UGNAMES URNAMES USER J tag tagAttr
	engine context __noSuchProperty__ loadWithNewGlobal exit quit
	Java importClass importPackage require module exports process load readFile readUrl
	filename arguments`
	for _, name := range strings.Fields(reserved) {
		names[name] = true
	}
	for name := range scriptMacros {
		names[name] = true
	}
	return names
})
