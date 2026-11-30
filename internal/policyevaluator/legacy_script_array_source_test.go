package policyevaluator

import (
	_ "embed"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/requestprocessor"
)

//go:embed rhino_array_source.js
var arraySource string

var arraySourceCode = goja.MustCompile("ranger-array-source", arraySource, true)

func (c *scriptContext) installArraySource(install goja.Value) {
	vm := c.vm
	factory, err := vm.RunProgram(arraySourceCode)
	if err != nil {
		panic(err)
	}
	bind, _ := goja.AssertFunction(factory)
	isArray := func(v goja.Value) bool {
		o, ok := v.(*goja.Object)
		return ok && o.IsRhinoScriptArray()
	}
	isObject := func(v goja.Value) bool {
		o, ok := v.(*goja.Object)
		return ok && o.IsRhinoScriptObject()
	}
	unsupported := func(kind string) {
		c.err = fmt.Errorf("unsupported Ranger Rhino %s", kind)
		panic(vm.NewTypeError(c.err.Error()))
	}
	_, err = bind(goja.Undefined(), install, vm.ToValue(isArray), vm.ToValue(isObject), vm.ToValue(rhinoSourceNumber), vm.ToValue(rhinoSourceKey), vm.ToValue(unsupported))
	if err != nil {
		panic(err)
	}
	obj := vm.Get("Object").ToObject(vm).Get("prototype").ToObject(vm)
	vm.GuardRhinoObjectSource(obj.Get("toSource").ToObject(vm), func() { unsupported("intrinsic Object.prototype.toSource") })
}

// TokenStream.stringToKeywordForES in the pinned Rhino. Seven keywords
// depend on the strictness of the calling frame.
func rhinoSourceKey(value goja.Value) string {
	key := scriptText(value)
	switch key {
	case "implements", "interface", "package", "private", "protected", "public", "static":
		return "mode"
	case "await", "break", "case", "catch", "class", "const", "continue", "debugger",
		"default", "delete", "do", "else", "enum", "export", "extends", "false",
		"finally", "for", "function", "if", "import", "in", "instanceof", "let", "new",
		"null", "return", "super", "switch", "this", "throw", "true", "try", "typeof",
		"undefined", "var", "void", "while", "with", "yield":
		return "quoted"
	}
	if requestprocessor.JavaIdentifierName(key) {
		return "bare"
	}
	return "quoted"
}

// Rhino DoubleFormatter selects the closest round-tripping decimal with a
// minimum precision of two significant digits when that changes a subnormal.
// Decimal.toString then uses fixed notation for decimal exponents -6..20.
func rhinoSourceNumber(n float64) string {
	switch {
	case math.IsNaN(n):
		return "NaN"
	case math.IsInf(n, 1):
		return "Infinity"
	case math.IsInf(n, -1):
		return "-Infinity"
	case n == 0 && math.Signbit(n):
		return "-0"
	case n == 0:
		return "0"
	}
	decimal := strconv.FormatFloat(n, 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(decimal, "e")
	if len(strings.TrimPrefix(mantissa, "-")) == 1 {
		decimal = strconv.FormatFloat(n, 'e', 1, 64)
		mantissa, exponent, _ = strings.Cut(decimal, "e")
		mantissa = strings.TrimSuffix(mantissa, ".0")
	}
	exp, _ := strconv.Atoi(exponent)
	if exp >= -6 && exp <= 20 {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	if exp >= 0 {
		return mantissa + "e+" + strconv.Itoa(exp)
	}
	return mantissa + "e" + strconv.Itoa(exp)
}
