package scriptcheck

import (
	"errors"

	"github.com/dop251/goja/ast"
)

// ErrGroupConstLoop is Rhino's syntax failure for a const loop header. It is
// detected only for the new, statically identified group-container source.
var ErrGroupConstLoop = errors.New("Invalid Rhino group const loop declaration")

// AnnotateGroupLoops transfers type-derived loop scopes to the executable AST.
// Store validation remains authoritative for unsupported bindings. This pass
// records which calls can receive the exact group Set and its known syntax failure.
func AnnotateGroupLoops(program *ast.Program) (map[*ast.CallExpression]bool, error) {
	found := false
	Walk(program, func(node ast.Node) {
		switch node.(type) {
		case *ast.ForInStatement, *ast.ForOfStatement:
			found = true
		}
	})
	if !found {
		return nil, nil
	}
	checker := New(true)
	checker.groupMemberCalls = make(map[*ast.CallExpression]bool)
	err := checker.Validate(program, true)
	if errors.Is(err, ErrGroupConstLoop) {
		return nil, err
	}
	return checker.groupMemberCalls, nil
}
