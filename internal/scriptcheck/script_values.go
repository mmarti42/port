package scriptcheck

import (
	"errors"
	"fmt"
	"sync"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
)

// Local JavaScript data and callable values belong to the VM. Only values
// crossing a Ranger/Java host boundary require a Ranger-specific shape check.
func (c scriptCheck) portable(kind valueKind) bool {
	switch kind {
	case void, boolean, text, number, null, scalar, textList, scalarList, jsValue, jsObject, localFunction, standardBuiltin, caughtError, attributeMap, groupMap, multiValueMap, groupAggregate:
		return true
	case requestContext, requestFields:
		return c.haveRoles
	default:
		return false
	}
}

func forbiddenMember(name string) bool {
	switch name {
	case "constructor", "__proto__", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__", "getClass":
		return true
	}
	return false
}

// Named ECMAScript intrinsics shared by Goja and the release's Rhino.
// Their ordinary methods come from the VM, never an emulation in the checker.
func standardGlobal(name string) bool {
	switch name {
	case "BigInt", "Reflect":
		return true
	case "StopIteration", "Array", "Object", "Boolean", "Number", "String", "RegExp", "Date", "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError", "EvalError", "Math", "JSON", "Map", "Set", "WeakMap", "WeakSet", "Symbol", "ArrayBuffer", "DataView", "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array", "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "parseFloat", "parseInt", "isFinite", "isNaN", "encodeURI", "decodeURI", "encodeURIComponent", "decodeURIComponent", "NaN", "Infinity":
		return true
	}
	return false
}

var intrinsicMembers = sync.OnceValue(func() map[string]map[string]bool {
	vm := goja.New()
	ret := map[string]map[string]bool{}
	for _, name := range vm.GlobalObject().GetOwnPropertyNames() {
		if !standardGlobal(name) {
			continue
		}
		if o, ok := vm.Get(name).(*goja.Object); ok {
			fields := map[string]bool{}
			for obj := o; obj != nil; obj = obj.Prototype() {
				for _, k := range obj.GetOwnPropertyNames() {
					fields[k] = true
				}
			}
			ret[name] = fields
		}
	}
	return ret
})

func checkStandardMember(name, key string) error {
	if name == "Math" && key == "f16round" {
		return nil
	}
	if name == "String" && key == "equalsIgnoreCase" {
		return nil
	}
	if name == "Map" && key == "groupBy" {
		return nil
	}
	if !intrinsicMembers()[name][key] {
		return fmt.Errorf("%s.%s is not a shared JavaScript intrinsic", name, key)
	}
	return nil
}

func (c scriptCheck) objectLiteral(obj *ast.ObjectLiteral) (valueKind, error) {
	for _, p := range obj.Value {
		var value ast.Expression
		switch field := p.(type) {
		case *ast.PropertyShort:
			value = &field.Name
		case *ast.PropertyKeyed:
			if field.Computed {
				if _, err := c.expression(field.Key); err != nil {
					return void, err
				}
			}
			if key, ok := field.Key.(*ast.StringLiteral); ok && forbiddenMember(key.Value.String()) {
				return void, fmt.Errorf("unsupported object key %q", key.Value)
			}
			value = field.Value
		case *ast.SpreadElement:
			value = field.Expression
		default:
			return void, fmt.Errorf("unsupported object member %T", p)
		}
		kind, err := c.expression(value)
		if err != nil {
			return void, err
		}
		canStoreString := c.retainedHostString(obj) || c.countedStrings[obj] && c.scope.owner("ctx") == nil
		if !c.portable(kind) && !(kind == hostText && canStoreString) {
			return void, errors.New("convert Java host values before storing them in a JavaScript object")
		}
	}
	return jsObject, nil
}
