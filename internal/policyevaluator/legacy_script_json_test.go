package policyevaluator

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/jtext"
)

// Keep the native JSON parser and reviver. Its standard Go token decoder can
// transport arbitrary JavaScript code units through a reversible projection.
func installScriptJSONCodec(vm *goja.Runtime) {
	vm.SetJSONParseStringCodec(func(source goja.String) (string, func(string) goja.String) {
		raw := scriptText(source)
		if !utf8.ValidString(raw) {
			raw = escapeRawJSONUnits(raw)
		}
		if !strings.Contains(raw, `\u`) {
			return raw, nil
		}
		input := []byte(raw)
		projected, err := jtext.ShieldJSON(input)
		if err != nil || bytes.Equal(input, projected) {
			return raw, nil
		}
		return string(projected), func(s string) goja.String { return vmText(vm, jtext.Unshield(s)) }
	})
}

func escapeRawJSONUnits(raw string) string {
	var out strings.Builder
	for i := 0; i < len(raw); {
		cp, size := jtext.CodePoint(raw[i:])
		if cp < 0xd800 || cp > 0xdfff {
			out.WriteString(raw[i : i+size])
		} else {
			// An escaped raw surrogate follows an illegal JSON backslash.
			// Preserve the parse error rather than creating a valid "\\u".
			slashes := 0
			for j := i - 1; j >= 0 && raw[j] == '\\'; j-- {
				slashes++
			}
			if slashes%2 == 1 {
				out.WriteRune(utf8.RuneError)
			} else {
				quoted, _ := jtext.Quote(raw[i : i+size])
				out.Write(quoted[1 : len(quoted)-1])
			}
		}
		i += size
	}
	return out.String()
}

// The Ranger JSON prelude creates detached, mutable JS arrays and ordinary
// objects. Goja's JSON.parse goes through encoding/json, which loses lone
// surrogates both in values and in object keys. Build this known JSON model
// with the VM's ordinary data properties and native UTF-16 strings instead.
func scriptJSONValue(vm *goja.Runtime, value any) goja.Value {
	switch v := value.(type) {
	case string:
		return vmText(vm, v)
	case *string:
		if v == nil {
			return goja.Null()
		}
		return vmText(vm, *v)
	case []string:
		items := make([]any, len(v))
		for i, s := range v {
			items[i] = vmText(vm, s)
		}
		return vm.NewArray(items...)
	case map[string]string:
		return scriptJSONObject(vm, v)
	case map[string][]string:
		return scriptJSONObject(vm, v)
	case map[string]map[string]string:
		return scriptJSONObject(vm, v)
	case map[string]any:
		return scriptJSONObject(vm, v)
	default:
		return vm.ToValue(value)
	}
}

func scriptJSONObject[T any](vm *goja.Runtime, values map[string]T) *goja.Object {
	obj := vm.NewObject()
	for _, key := range slices.Sorted(maps.Keys(values)) {
		value := scriptJSONValue(vm, values[key])
		if utf8.ValidString(key) {
			_ = obj.DefineDataProperty(key, value, goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE)
		} else {
			// Set(string, ...) takes a UTF-8 key; use the intrinsic keyed
			// operation for strings that require the VM's UTF-16 API.
			set, _ := goja.AssertFunction(vm.Get("Reflect").ToObject(vm).Get("set"))
			_, err := set(goja.Undefined(), obj, vmText(vm, key), value)
			if err != nil {
				panic(err)
			}
		}
	}
	return obj
}
