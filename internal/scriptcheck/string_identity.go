package scriptcheck

import "github.com/dop251/goja/ast"

// RuntimeStringIdentity identifies comparisons that can involve a local alias.
// The VM can distinguish one returned wrapper from two different values. Two
// independent Java objects containing equal text require separate provenance.
func RuntimeStringIdentity(expr *ast.BinaryExpression) bool {
	_, left := expr.Left.(*ast.Identifier)
	_, right := expr.Right.(*ast.Identifier)
	return left || right
}
