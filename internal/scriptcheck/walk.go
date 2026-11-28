package scriptcheck

import (
	"reflect"

	"github.com/dop251/goja/ast"
)

// Walk visits the parsed script nodes once, without following runtime objects.
func Walk(p *ast.Program, visit func(ast.Node)) {
	seen := map[ast.Node]bool{}
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return
			}
			if v.Kind() == reflect.Pointer {
				n, ok := v.Interface().(ast.Node)
				if !ok || seen[n] {
					return
				}
				seen[n] = true
				visit(n)
			}
			walk(v.Elem())
		case reflect.Slice:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.Struct:
			if v.Type().PkgPath() != "github.com/dop251/goja/ast" {
				return
			}
			for i := 0; i < v.NumField(); i++ {
				if v.Field(i).CanInterface() {
					walk(v.Field(i))
				}
			}
		}
	}
	walk(reflect.ValueOf(p.Body))
}
