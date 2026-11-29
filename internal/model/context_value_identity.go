package model

import (
	"encoding/json"
	"math"
)

// ContextValueStringIdentity describes one Object.toString() invocation on
// the types returned by JavaValueMap. A String returns itself; its identity
// must be supplied by the reader that produced it.
func ContextValueStringIdentity(value any) JavaStringIdentity {
	switch v := value.(type) {
	case bool:
		return JSONBooleanString(v)
	case json.Number, int, int32, int64:
		return freshJavaStringReference()
	case javaDouble:
		return ContextValueStringIdentity(float64(v))
	case float64:
		if math.IsInf(v, 0) || math.IsNaN(v) {
			return javaInternedString(javaFloatString(v))
		}
		return freshJavaStringReference()
	case []any:
		if len(v) == 0 {
			return javaInternedString("[]")
		}
		return freshJavaStringReference()
	case javaObjectValue:
		if len(v.keys) == 0 {
			return javaInternedString("{}")
		}
		return freshJavaStringReference()
	}
	return JavaStringIdentity{}
}
