package scriptcheck

import (
	"errors"
	"sort"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

// ParseStatic returns no program for a script Rhino cannot parse. Its caller
// sees a null result and none of the script's statements ran. A nil Checker
// requests syntax classification only. Static binding validation at publication
// uses a Checker shared by all fragments of one request expression.
func (c *Checker) ParseStatic(name, source string) (*ast.Program, error) {
	p, err := parser.ParseFile(nil, name, source, 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach)
	if err != nil {
		if p != nil && c.commonParseError(p, err) {
			return nil, nil
		}
		return nil, err
	}
	if strings.Contains(source, "...") {
		var invalid bool
		Walk(p, func(n ast.Node) {
			switch node := n.(type) {
			case *ast.CallExpression:
				invalid = invalid || hasSpreadArgument(node.ArgumentList)
			case *ast.NewExpression:
				invalid = invalid || hasSpreadArgument(node.ArgumentList)
			case *ast.ArrayPattern:
				invalid = invalid || node.Rest != nil
			case *ast.ObjectPattern:
				invalid = invalid || node.Rest != nil
			}
		})
		if invalid {
			return nil, nil
		}
	}
	return p, nil
}

func (c *Checker) ValidateStatic(name, source string, condition bool) error {
	p, err := c.ParseStatic(name, source)
	if err != nil || p == nil {
		return err
	}
	err = c.Validate(p, condition)
	if condition && errors.Is(err, ErrGroupConstLoop) {
		return nil
	}
	return err
}

// Recognize the two Rhino-specific invalid loop forms, a missing operand, a misplaced
// delimiter or an unterminated quoted string in otherwise parseable JS. The
// candidate repair establishes the location and is discarded without execution.
func (c *Checker) commonParseError(p *ast.Program, err error) bool {
	list, ok := err.(parser.ErrorList)
	if !ok || len(list) == 0 {
		return false
	}
	switch list[0].Message {
	case "Invalid Rhino for each const declaration", "Invalid Rhino for each of loop":
		return true
	}
	source := p.File.Source()
	parses := func(candidate string) bool {
		tree, err := parser.ParseFile(nil, "", candidate, 0, parser.WithDisableSourceMaps, parser.WithRhinoExpressionClosures, parser.WithRhinoForEach)
		if err != nil || c == nil {
			return err == nil
		}
		// Check earlier template declarations without publishing any new
		// bindings or eval sites from the failed fragment or its repair.
		probe := New(c.haveRoles)
		probe.scope = cloneScope(c.scope)
		return probe.Validate(tree, true) == nil
	}
	first := list[0]
	switch first.Message {
	case "Unexpected end of input":
		for _, end := range []string{"0", ")", "]", "}"} {
			if parses(source + end) {
				return true
			}
		}
		return false
	case "Unexpected token ;", "Unexpected token )", "Unexpected token ]", "Unexpected token }", "Unexpected token ILLEGAL", "Unexpected token if":
	default:
		return false
	}
	// Goja's File.Position uses byte columns and ECMAScript line terminators.
	offset := sort.Search(len(source), func(off int) bool {
		pos := p.File.Position(off)
		return pos.Line > first.Position.Line || pos.Line == first.Position.Line && pos.Column >= first.Position.Column
	})
	if offset == len(source) {
		return false
	}
	switch source[offset] {
	case 'i':
		// An if statement cannot be the returned expression of a Rhino
		// expression closure. Goja recovers a top-level declaration followed
		// by that if statement. Check bindings in their original function
		// scope by bracing the statement for the discarded validation pass.
		if first.Message != "Unexpected token if" || len(list) != 1 {
			return false
		}
		for i := 1; i < len(p.Body); i++ {
			fn, declared := p.Body[i-1].(*ast.FunctionDeclaration)
			stmt, conditional := p.Body[i].(*ast.IfStatement)
			if !declared || !conditional || int(fn.Function.Body.LeftBrace)-p.File.Base() != offset {
				continue
			}
			end := int(stmt.Idx1()) - p.File.Base()
			if end <= offset || end > len(source) {
				return false
			}
			return parses(source[:offset] + "{" + source[offset:end] + "\n}" + source[end:])
		}
	case '\'', '"':
		return first.Message == "Unexpected token ILLEGAL" && parses(source+source[offset:offset+1])
	case ';':
		return parses(source[:offset] + "0" + source[offset:])
	case ')', ']', '}':
		return parses(source[:offset]+source[offset+1:]) || parses(source[:offset]+"0"+source[offset:])
	}
	return false
}
