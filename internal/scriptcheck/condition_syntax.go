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
			switch call := n.(type) {
			case *ast.CallExpression:
				invalid = invalid || hasSpreadArgument(call.ArgumentList)
			case *ast.NewExpression:
				invalid = invalid || hasSpreadArgument(call.ArgumentList)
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
	case "Unexpected token ;", "Unexpected token )", "Unexpected token ]", "Unexpected token }", "Unexpected token ILLEGAL":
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
	case '\'', '"':
		return first.Message == "Unexpected token ILLEGAL" && parses(source+source[offset:offset+1])
	case ';':
		return parses(source[:offset] + "0" + source[offset:])
	case ')', ']', '}':
		return parses(source[:offset]+source[offset+1:]) || parses(source[:offset]+"0"+source[offset:])
	}
	return false
}
