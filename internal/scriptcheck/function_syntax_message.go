package scriptcheck

import (
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/token"
	"github.com/mmarti42/port/internal/rhino"
)

const syntaxWhitespace = " \t\v\f\r\n\u2028\u2029"

// Only called for a body whose failed parse and first location were proved.
// Rhino Parser.returnOrYield treats ) and ] as an omitted operand;
// autoInsertSemicolon then reports msg.no.semi.stmt on the same line. With
// a semicolon or newline, primaryExpr sees a new statement and reports msg.syntax.
func functionSyntaxMessage(args []ast.Expression, line int) rhino.MessageID {
	if line < 1 || len(args) == 0 {
		return rhino.UnknownMessage
	}
	for _, arg := range args[:len(args)-1] {
		name := arg.(*ast.StringLiteral).Value.String()
		if kw, _ := token.IsKeyword(name); kw != 0 || name == "yield" || name == "await" {
			return rhino.UnknownMessage
		}
	}
	body := args[len(args)-1].(*ast.StringLiteral).Value.String()
	first := strings.TrimLeft(body, syntaxWhitespace+";")
	msg := rhino.SyntaxError
	if tail, ok := strings.CutPrefix(first, "return"); ok {
		first = strings.TrimLeft(tail, syntaxWhitespace+";")
		separator := tail[:len(tail)-len(first)]
		if !strings.ContainsAny(separator, ";\r\n\u2028\u2029") {
			msg = rhino.MissingSemicolon
		}
	}
	if strings.HasPrefix(first, ")") || strings.HasPrefix(first, "]") {
		return msg
	}
	return rhino.UnknownMessage
}
