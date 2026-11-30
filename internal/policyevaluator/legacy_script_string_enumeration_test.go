package policyevaluator

import (
	"fmt"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// Names in JavaMembers.getIds() order and the method signatures observed
// through the pinned JSR-223 engine. Strings are inert descriptions.
var stringHostNames = []string{
	"getClass", "toCharArray", "codePointAt", "stripIndent", "replace", "resolveConstantDesc",
	"compareTo", "describeConstable", "getBytes", "empty", "split", "strip", "trim",
	"toUpperCase", "equalsIgnoreCase", "codePointBefore", "indexOf", "compareToIgnoreCase",
	"codePoints", "toLowerCase", "concat", "matches", "contains", "endsWith", "stripLeading",
	"wait", "blank", "indent", "formatted", "notifyAll", "regionMatches", "replaceFirst",
	"isBlank", "replaceAll", "substring", "notify", "transform", "hashCode", "repeat", "lines",
	"class", "codePointCount", "translateEscapes", "intern", "getChars", "contentEquals",
	"isEmpty", "length", "subSequence", "lastIndexOf", "bytes", "equals", "toString",
	"offsetByCodePoints", "chars", "charAt", "startsWith",
	"stripTrailing",
}

var stringHostSignatures = map[string]string{
	"getClass":            "java.lang.Class getClass()",
	"toCharArray":         "char[] toCharArray()",
	"codePointAt":         "int codePointAt(int)",
	"stripIndent":         "java.lang.String stripIndent()",
	"replace":             "java.lang.String replace(java.lang.CharSequence,java.lang.CharSequence)\njava.lang.String replace(char,char)",
	"resolveConstantDesc": "java.lang.String resolveConstantDesc(java.lang.invoke.MethodHandles$Lookup)",
	"compareTo":           "int compareTo(java.lang.Object)\nint compareTo(java.lang.String)",
	"describeConstable":   "java.util.Optional describeConstable()",
	"getBytes":            "void getBytes(int,int,byte[],int)\nbyte[] getBytes()\nbyte[] getBytes(java.lang.String)\nbyte[] getBytes(java.nio.charset.Charset)",
	"split":               "java.lang.String[] split(java.lang.String,int)\njava.lang.String[] split(java.lang.String)",
	"strip":               "java.lang.String strip()",
	"trim":                "java.lang.String trim()",
	"toUpperCase":         "java.lang.String toUpperCase()\njava.lang.String toUpperCase(java.util.Locale)",
	"equalsIgnoreCase":    "boolean equalsIgnoreCase(java.lang.String)",
	"codePointBefore":     "int codePointBefore(int)",
	"indexOf":             "int indexOf(java.lang.String)\nint indexOf(int)\nint indexOf(int,int)\nint indexOf(java.lang.String,int)",
	"compareToIgnoreCase": "int compareToIgnoreCase(java.lang.String)",
	"codePoints":          "java.util.stream.IntStream codePoints()",
	"toLowerCase":         "java.lang.String toLowerCase(java.util.Locale)\njava.lang.String toLowerCase()",
	"concat":              "java.lang.String concat(java.lang.String)",
	"matches":             "boolean matches(java.lang.String)",
	"contains":            "boolean contains(java.lang.CharSequence)",
	"endsWith":            "boolean endsWith(java.lang.String)",
	"stripLeading":        "java.lang.String stripLeading()",
	"wait":                "void wait(long,int)\nvoid wait()\nvoid wait(long)",
	"indent":              "java.lang.String indent(int)",
	"formatted":           "java.lang.String formatted(java.lang.Object[])",
	"notifyAll":           "void notifyAll()",
	"regionMatches":       "boolean regionMatches(boolean,int,java.lang.String,int,int)\nboolean regionMatches(int,java.lang.String,int,int)",
	"replaceFirst":        "java.lang.String replaceFirst(java.lang.String,java.lang.String)",
	"isBlank":             "boolean isBlank()",
	"replaceAll":          "java.lang.String replaceAll(java.lang.String,java.lang.String)",
	"substring":           "java.lang.String substring(int,int)\njava.lang.String substring(int)",
	"notify":              "void notify()",
	"transform":           "java.lang.Object transform(java.util.function.Function)",
	"hashCode":            "int hashCode()",
	"repeat":              "java.lang.String repeat(int)",
	"lines":               "java.util.stream.Stream lines()",
	"codePointCount":      "int codePointCount(int,int)",
	"translateEscapes":    "java.lang.String translateEscapes()",
	"intern":              "java.lang.String intern()",
	"getChars":            "void getChars(int,int,char[],int)",
	"contentEquals":       "boolean contentEquals(java.lang.StringBuffer)\nboolean contentEquals(java.lang.CharSequence)",
	"isEmpty":             "boolean isEmpty()",
	"length":              "int length()",
	"subSequence":         "java.lang.CharSequence subSequence(int,int)",
	"lastIndexOf":         "int lastIndexOf(int)\nint lastIndexOf(java.lang.String)\nint lastIndexOf(int,int)\nint lastIndexOf(java.lang.String,int)",
	"equals":              "boolean equals(java.lang.Object)",
	"toString":            "java.lang.String toString()",
	"offsetByCodePoints":  "int offsetByCodePoints(int,int)",
	"chars":               "java.util.stream.IntStream chars()",
	"charAt":              "char charAt(int)",
	"startsWith":          "boolean startsWith(java.lang.String,int)\nboolean startsWith(java.lang.String)",
	"stripTrailing":       "java.lang.String stripTrailing()",
}

func enableStringEnumeration(c *scriptContext) {
	var members map[string]goja.Value
	vm := c.vm
	enumerate := func(object *goja.Object, text goja.String) {
		if members == nil {
			members = newJavaMembers(c, "String", stringHostSignatures)
			installMemberAccess(c, members, stringHostSignatures, "java.lang.String", nil, nil)
		}
		object.SetRhinoValueEnumerator(stringHostNames, func(name string) goja.Value {
			switch name {
			case "empty":
				return vm.ToValue(text.Length() == 0)
			case "blank":
				return vm.ToValue(model.JavaBlank(scriptText(text)))
			case "bytes":
				// Java's bean getter creates a fresh raw byte[] each time.
				return vm.NewRhinoOpaqueHost(func() goja.String {
					panic(vm.NewRhinoInternalError("Invalid JavaScript value of type [B"))
				}, func() {
					c.err = fmt.Errorf("inspection of an enumerated Java String byte array is unsupported")
					panic(vm.NewTypeError("%s", c.err))
				})
			}
			return members[name]
		})
		object.EnableRhinoKeyEnumeration()
	}
	vm.SetRhinoStringEnumeration(enumerate)
	original := vm.Get("Object").ToObject(vm).Get("create")
	create, _ := goja.AssertFunction(original)
	_ = vm.Set(countedStringPrototypeBinding, func(call goja.FunctionCall) goja.Value {
		proto := call.Argument(1)
		var text goja.String
		if obj, ok := proto.(*goja.Object); ok {
			text, _ = obj.HostBindingValue().(goja.String)
		}
		if call.Argument(0) != original || text == nil && !goja.IsNull(proto) {
			c.err = fmt.Errorf("local string enumeration requires Object.create and a request string or null")
			panic(vm.NewTypeError("%s", c.err))
		}
		result, err := create(goja.Undefined(), proto)
		if err != nil {
			panic(err)
		}
		if text != nil {
			// The proof admits only an otherwise untouched, locally counted
			// child. Its inherited enumerable members are the string's table.
			enumerate(result.(*goja.Object), text)
		}
		return result
	})
}
