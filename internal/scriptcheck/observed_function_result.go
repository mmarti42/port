package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
)

// ClosedResultUse describes the sole consumer of the immediate invocation's
// result. These operations cannot observe a plain object's fields or identity.
type ClosedResultUse uint8

const (
	ClosedResultType ClosedResultUse = iota + 1
	ClosedResultTruth
)

type ObservedFunction struct {
	Slot *ast.Expression
	Body *ast.Program
	Use  ClosedResultUse
}

func ObservedFunctionResults(p *ast.Program) map[*ast.CallExpression]ObservedFunction {
	source := p.File.Source()
	if !strings.Contains(source, "Function") && !strings.Contains(source, "\\u") {
		return nil
	}
	sites := make(map[*ast.CallExpression]ObservedFunction)
	Walk(p, func(n ast.Node) {
		var operand ast.Expression
		use := ClosedResultTruth
		switch e := n.(type) {
		case *ast.UnaryExpression:
			if e.Operator == token.TYPEOF {
				use = ClosedResultType
			} else if e.Operator != token.NOT {
				return
			}
			operand = e.Operand
		case *ast.IfStatement:
			operand = e.Test
		case *ast.ConditionalExpression:
			operand = e.Test
		default:
			return
		}
		call, ok := operand.(*ast.CallExpression)
		if !ok {
			return
		}
		hasRecord := false
		slot, body := closedConstructorWithReturn(call.Callee, func(expr ast.Expression, params map[string]bool) bool {
			return closedDataResult(expr, params, &hasRecord)
		})
		if body != nil && hasRecord {
			sites[call] = ObservedFunction{Slot: slot, Body: body, Use: use}
		}
	})
	return sites
}

// The isolated VM evaluates data-property initializers in source order and
// selects the conditional branch at runtime. Both branches must satisfy this
// check. Computed keys, accessors, spreads and prototype setters are excluded.
func closedDataResult(expr ast.Expression, params map[string]bool, hasRecord *bool) bool {
	switch e := expr.(type) {
	case *ast.ConditionalExpression:
		return closedExpression(e.Test, params) && closedDataResult(e.Consequent, params, hasRecord) && closedDataResult(e.Alternate, params, hasRecord)
	case *ast.ObjectLiteral:
		*hasRecord = true
		for _, item := range e.Value {
			switch field := item.(type) {
			case *ast.PropertyKeyed:
				if field.Computed || field.Kind != ast.PropertyKindValue || !literalDataKey(field.Key) || !closedDataResult(field.Value, params, hasRecord) {
					return false
				}
			case *ast.PropertyShort:
				if field.Initializer != nil || forbiddenMember(field.Name.Name.String()) || !closedExpression(&field.Name, params) {
					return false
				}
			default:
				return false
			}
		}
		return true
	default:
		return closedExpression(expr, params)
	}
}

func literalDataKey(key ast.Expression) bool {
	switch k := key.(type) {
	case *ast.StringLiteral:
		return !forbiddenMember(k.Value.String())
	case *ast.NumberLiteral:
		return !strings.HasSuffix(k.Literal, "n")
	default:
		return false
	}
}
