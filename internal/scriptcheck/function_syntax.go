package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// Recognize a misplaced delimiter in the shared scalar-expression grammar.
// Goja locates the invalid token. Substituting one numeric literal must yield
// a completely checked function, with that literal at the original location.
// Neither the invalid body nor its repaired witness is executed.
func knownFunctionSyntaxError(args []ast.Expression) bool {
	head, body, ok := literalFunctionParts(args)
	if !ok || len(args) == 0 {
		return false
	}
	source := head + "\n" + body + "\n})"
	broken, err := parser.ParseFile(nil, "literal Function", source, 0, parser.WithDisableSourceMaps)
	list, ok := err.(parser.ErrorList)
	if !ok || len(list) == 0 || broken == nil {
		return false
	}
	first := list[0]
	var delim byte
	switch first.Message {
	case "Unexpected token )":
		delim = ')'
	case "Unexpected token ]":
		delim = ']'
	case "Unexpected token ;":
		delim = ';'
	default:
		return false
	}
	prefix := len(head) + 1
	for offset := 0; offset < len(body); {
		found := strings.IndexByte(body[offset:], delim)
		if found < 0 {
			break
		}
		at := offset + found
		if broken.File.Position(prefix+at) == first.Position {
			fixed := append([]ast.Expression(nil), args...)
			fixed[len(fixed)-1] = &ast.StringLiteral{Value: unistring.NewFromString(body[:at] + "0" + body[at+1:])}
			_, tree := closedConstructor(&ast.CallExpression{Callee: &ast.Identifier{Name: "Function"}, ArgumentList: fixed})
			if tree == nil {
				return false
			}
			witness := false
			Walk(tree, func(n ast.Node) {
				if lit, ok := n.(*ast.NumberLiteral); ok && lit.Literal == "0" && int(lit.Idx) == prefix+at+tree.File.Base() {
					witness = true
				}
			})
			return witness
		}
		offset = at + 1
	}
	return false
}

// Rhino's message is localized; its name and the type of its message are
// stable. Prevent the caught value and locale-dependent text from escaping.
func portableSyntaxCatch(body *ast.BlockStatement, binding *ast.Identifier) bool {
	allowed := map[*ast.Identifier]bool{}
	walkNodes(body, func(n ast.Node) bool {
		var field *ast.DotExpression
		switch node := n.(type) {
		case *ast.DotExpression:
			if node.Identifier.Name == "name" {
				field = node
			}
		case *ast.UnaryExpression:
			if member, ok := node.Operand.(*ast.DotExpression); ok && node.Operator == token.TYPEOF && member.Identifier.Name == "message" {
				field = member
			}
		}
		if field != nil {
			if id, ok := field.Left.(*ast.Identifier); ok {
				allowed[id] = true
			}
		}
		return true
	})
	valid := true
	walkNodes(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Identifier:
			if (node.Name == binding.Name && !allowed[node]) || (node.Name != binding.Name && node.Name != "undefined") {
				valid = false
			}
		case *ast.PropertyShort:
			valid = false
		case *ast.ThisExpression, *ast.CallExpression, *ast.NewExpression, *ast.FunctionLiteral,
			*ast.ArrowFunctionLiteral, *ast.ClassLiteral, *ast.BracketExpression, *ast.AssignExpression:
			valid = false
		}
		return valid
	})
	return valid
}
