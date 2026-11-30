package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/dop251/goja/unistring"
)

// Each replacement is a witness that Goja needed an operand at that exact
// position in the shared scalar grammar. Only the original policy catch
// executes. Bound the number of full parses even on an untrusted policy.
func knownFunctionSyntaxError(args []ast.Expression) (line int, ok bool) {
	head, body, ok := literalFunctionParts(args)
	if !ok || len(args) == 0 {
		return 0, false
	}
	const maxFaults = 8
	prefix := len(head) + 1
	repaired := []byte(body)
	var positions []int
	for {
		source := head + "\n" + string(repaired) + "\n})"
		tree, err := parser.ParseFile(nil, "literal Function", source, 0, parser.WithDisableSourceMaps)
		if err == nil {
			break
		}
		list, ok := err.(parser.ErrorList)
		if !ok || len(list) == 0 || tree == nil || len(positions) == maxFaults {
			return 0, false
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
			return 0, false
		}
		start := 0
		if len(positions) != 0 {
			start = positions[len(positions)-1] + 1
		}
		found := -1
		for at := start; at < len(repaired); at++ {
			if repaired[at] == delim && tree.File.Position(prefix+at) == first.Position {
				found = at
				break
			}
		}
		if found < 0 {
			return 0, false
		}
		if len(positions) == 0 {
			// The wrapper introduces exactly one line before the first body byte.
			line = first.Position.Line - 1
		}
		positions = append(positions, found)
		repaired[found] = '0'
	}
	if len(positions) == 0 {
		return 0, false
	}
	fixed := append([]ast.Expression(nil), args...)
	fixed[len(fixed)-1] = &ast.StringLiteral{Value: unistring.NewFromString(string(repaired))}
	_, tree := closedConstructor(&ast.CallExpression{Callee: &ast.Identifier{Name: "Function"}, ArgumentList: fixed})
	if tree == nil {
		return 0, false
	}
	base := prefix + tree.File.Base()
	pending := make(map[int]bool, len(positions))
	for _, pos := range positions {
		pending[pos+base] = true
	}
	if !portableSyntaxPrefix(body[:positions[0]]) {
		line = 0
	}
	Walk(tree, func(n ast.Node) {
		if lit, ok := n.(*ast.NumberLiteral); ok {
			if lit.Literal == "0" {
				delete(pending, int(lit.Idx))
			}
			if int(lit.Idx) < base+positions[0] && !plainSyntaxInteger(lit.Literal) {
				line = 0
			}
		}
	})
	return line, len(pending) == 0
}

// Earlier Rhino-specific lexical errors can change the source line. For
// example Rhino rejects a legacy octal literal after a strict directive.
// Preserve the existing name/type proof when an exact location is unproven.
func portableSyntaxPrefix(src string) bool {
	if strings.ContainsAny(src, "\\`#") || strings.Contains(src, "<!--") || strings.Contains(src, "-->") {
		return false
	}
	for _, r := range src {
		if r > 127 && r != '\u2028' && r != '\u2029' {
			return false
		}
	}
	return true
}

func plainSyntaxInteger(literal string) bool {
	if len(literal) == 0 || len(literal) > 1 && literal[0] == '0' {
		return false
	}
	return strings.Trim(literal, "0123456789") == ""
}

// Rhino's message is localized; its name and the type of its message are
// stable. Prevent the caught value and locale-dependent text from escaping.
func portableSyntaxCatch(body *ast.BlockStatement, binding *ast.Identifier, line int, knownMessage bool) bool {
	allowed := map[*ast.Identifier]bool{}
	lineReads := map[ast.Expression]bool{}
	messageReads := map[ast.Expression]bool{}
	walkNodes(body, func(n ast.Node) bool {
		var field *ast.DotExpression
		switch node := n.(type) {
		case *ast.BinaryExpression:
			lineReads[node.Left], lineReads[node.Right] = true, true
			if knownMessage {
				switch node.Operator {
				case token.EQUAL, token.NOT_EQUAL, token.STRICT_EQUAL, token.STRICT_NOT_EQUAL:
					if _, ok := node.Left.(*ast.StringLiteral); ok {
						messageReads[node.Right] = true
					}
					if _, ok := node.Right.(*ast.StringLiteral); ok {
						messageReads[node.Left] = true
					}
				}
			}
		case *ast.ExpressionStatement:
			lineReads[node.Expression] = true
		case *ast.IfStatement:
			lineReads[node.Test] = true
		case *ast.ConditionalExpression:
			lineReads[node.Test] = true
		case *ast.DotExpression:
			if node.Identifier.Name == "name" || node.Identifier.Name == "lineNumber" && line > 0 && lineReads[node] || node.Identifier.Name == "message" && messageReads[node] {
				field = node
			}
		case *ast.UnaryExpression:
			switch node.Operator {
			case token.TYPEOF, token.PLUS, token.MINUS, token.NOT, token.VOID:
				lineReads[node.Operand] = true
			}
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
