package policyevaluator

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/rhino"
)

const scriptLogger = "org.apache.ranger.plugin.policyengine.RangerRequestScriptEvaluator"

// Collections retain their original Java values separately from JS-visible properties.
type scriptLogCollection []any

var nextLogObjectID atomic.Uint32

func bindScriptLogging(c *scriptContext) {
	levels := map[string]slog.Level{
		"logDebug": slog.LevelDebug, "logInfo": slog.LevelInfo,
		"logWarn": slog.LevelWarn, "logError": slog.LevelError, "logFatal": slog.LevelError,
	}
	var identities map[*goja.Object]uint32
	stringValue, _ := goja.AssertFunction(c.vm.Get("String").ToObject(c.vm).Get("prototype").ToObject(c.vm).Get("valueOf"))
	for name, level := range levels {
		c.methods[name] = c.vm.ToValue(func(call goja.FunctionCall) goja.Value {
			if len(call.Arguments) != 1 {
				types := make([]string, len(call.Arguments))
				for i, arg := range call.Arguments {
					switch {
					case goja.IsNumber(arg) || goja.IsBigInt(arg):
						types[i] = "number"
					case goja.IsString(arg):
						types[i] = "string"
					case goja.IsNull(arg):
						types[i] = "null"
					case goja.IsUndefined(arg):
						types[i] = "undefined"
					case arg.ExportType() == reflect.TypeFor[bool]():
						types[i] = "boolean"
					default:
						c.err = fmt.Errorf("unsupported Java method signature for ctx.%s", name)
						panic(c.vm.NewTypeError(c.err.Error()))
					}
				}
				signature := scriptLogger + "." + name + "(" + strings.Join(types, ",") + ")"
				panic(c.vm.NewRhinoInternalError(fmt.Sprintf(c.locale.Text(rhino.MissingJavaMethod), signature)))
			}
			value := call.Argument(0)
			message := ""
			if obj, ok := value.(*goja.Object); ok {
				if host := obj.HostBindingValue(); host != nil && !goja.IsUndefined(host) {
					message = scriptText(host)
				} else if collection, ok := obj.HostBindingReference().(scriptLogCollection); ok {
					message = model.JavaValueString([]any(collection))
				} else {
					switch class := obj.ClassName(); class {
					case "Object":
						tag := "Object"
						if custom, ok := obj.GetSymbol(goja.SymToStringTag).(goja.String); ok {
							tag = scriptText(custom)
						}
						message = "[object " + tag + "]"
					case "String":
						raw, err := stringValue(obj)
						if err != nil {
							panic(err)
						}
						message = scriptText(raw)
					case "Number":
						message = c.vm.ToValue(obj.Export()).String()
					case "Array", "Date", "Boolean", "Function":
						if identities == nil {
							identities = make(map[*goja.Object]uint32)
						}
						id, seen := identities[obj]
						if !seen {
							id = nextLogObjectID.Add(1)
							identities[obj] = id
						}
						native := "Native" + class
						if class == "Function" {
							native = "JSFunction"
						}
						message = fmt.Sprintf("org.mozilla.javascript.%s@%x", native, id)
					default:
						c.err = fmt.Errorf("unsupported Rhino log message of class %s", class)
						panic(c.vm.NewTypeError(c.err.Error()))
					}
				}
			} else if goja.IsNumber(value) || goja.IsBigInt(value) {
				var n float64
				if goja.IsBigInt(value) {
					n, _ = value.Export().(*big.Int).Float64()
				} else {
					n = value.ToFloat()
				}
				switch {
				case n == 1<<63:
					panic(c.vm.NewRhinoInternalError(fmt.Sprintf(c.locale.Text(rhino.JavaConversion), value.String(), "java.lang.Long")))
				case n >= math.MinInt64 && n < 1<<63 && n == math.Trunc(n):
					message = strconv.FormatInt(int64(n), 10)
				case goja.IsBigInt(value):
					message = value.String()
				default:
					message = model.JavaValueString(n)
				}
			} else if symbol, ok := value.(*goja.Symbol); ok {
				message = "Symbol(" + symbol.String() + ")"
			} else {
				message = scriptText(value)
			}
			slog.LogAttrs(context.Background(), level, message, slog.String("logger", scriptLogger))
			return goja.Undefined()
		})
	}
}
