package policyevaluator

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/scriptcheck"
)

// Java Pattern's dot excludes line terminators, including CR and Unicode separators.
var expressionPattern = regexp.MustCompile("\\$\\{\\{([^\\r\\n\\x{85}\\x{2028}\\x{2029}]*?)\\}\\}")

// RequestExpressions returns the script sources found by RangerRequestExprResolver.
func RequestExpressions(text string) []string {
	var result []string
	for _, match := range expressionPattern.FindAllStringSubmatch(text, -1) {
		result = append(result, match[1])
	}
	return result
}

type expressionPart struct {
	start, end int
	source     string
	program    *compiledScript
}

type expressionTemplate struct {
	text              string
	parts             []expressionPart
	needsJSON         bool
	inspectIntrinsics bool
}

func compileTemplate(text string) (expressionTemplate, error) {
	t := expressionTemplate{text: text}
	t.needsJSON = jsonVariables.MatchString(text)
	var checker *scriptcheck.Checker
	if mayCallEval(text) {
		for _, source := range RequestExpressions(text) {
			if mayCallEval(source) && callsEval("request-expression", PrepareScript(source)) {
				checker = scriptcheck.New(true)
				break
			}
		}
	}
	for _, pos := range expressionPattern.FindAllStringSubmatchIndex(text, -1) {
		source := text[pos[2]:pos[3]]
		p, err := compileScriptWith("request-expression", source, checker)
		if err != nil {
			return t, fmt.Errorf("invalid Ranger request expression %q: %w", source, err)
		}
		t.inspectIntrinsics = t.inspectIntrinsics || p.inspectIntrinsics
		t.parts = append(t.parts, expressionPart{pos[0], pos[1], source, p})
	}
	return t, nil
}

func (t expressionTemplate) resolve(r model.AccessRequest) (string, error) {
	if len(t.parts) == 0 {
		return t.text, nil
	}
	var out strings.Builder
	end := 0
	state, err := newScriptRuntime(r, t.needsJSON)
	if err != nil {
		return "", err
	}
	if t.inspectIntrinsics {
		state.ensureIntrinsics()
	}
	for _, part := range t.parts {
		out.WriteString(t.text[end:part.start])
		value, _, err := state.run(part.program)
		if err != nil {
			return "", err
		}
		if value != nil && !goja.IsNull(value) {
			var text string
			if object, ok := value.(*goja.Object); ok {
				// NativeObject.toString() on Java returns its class description
				// even when the JS object defines a custom toString method.
				if object.ClassName() == "Object" && (object.Prototype() == state.objectPrototype || object.Prototype() == nil) {
					text = "[object Object]"
				} else {
					return "", fmt.Errorf("Ranger request expression %q returned a nonportable object; convert it to a JS string explicitly", part.source)
				}
			} else {
				text = scriptText(value)
			}
			if err := appendReplacement(&out, text, t.text[part.start:part.end], part.source); err != nil {
				return "", err
			}
		}
		end = part.end
	}
	out.WriteString(t.text[end:])
	return out.String(), nil
}

// Ranger passes the computed string directly to java.util.regex.Matcher.appendReplacement.
// Its group zero is the entire placeholder and its only capture group is named expr.
func appendReplacement(out *strings.Builder, value, whole, expression string) error {
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
			if i == len(value) {
				return fmt.Errorf("incomplete escape in expression replacement")
			}
			out.WriteByte(value[i])
		case '$':
			i++
			if i == len(value) {
				return fmt.Errorf("missing group in expression replacement")
			}
			if strings.HasPrefix(value[i:], "{expr}") {
				out.WriteString(expression)
				i += len("{expr}") - 1
				continue
			}
			if value[i] != '0' && value[i] != '1' {
				return fmt.Errorf("invalid group in expression replacement")
			}
			for value[i] == '0' && i+1 < len(value) && (value[i+1] == '0' || value[i+1] == '1') {
				i++
			}
			if value[i] == '0' {
				out.WriteString(whole)
			} else {
				out.WriteString(expression)
			}
		default:
			out.WriteByte(value[i])
		}
	}
	return nil
}
