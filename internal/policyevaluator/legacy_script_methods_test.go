package policyevaluator

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dop251/goja"
	"github.com/mmarti42/port/internal/model"
)

// bindRangerMacros provides the methods referenced by getMacrosMap, including
// the plain and quoted CSV overloads used in request expressions and filters.
func bindRangerMacros(c *scriptContext, r model.AccessRequest, user map[string]string, groups, roles []string, groupValues map[string][]string, tagNames []string, initAttributes func()) {
	bind := func(name string, f any) { c.methods[name] = c.vm.ToValue(f) }
	tagValues := func(attribute string) []string {
		var matches []string
		if strings.TrimSpace(attribute) != "" {
			for _, tag := range r.Tags {
				if v, ok := tag.Attributes[attribute]; ok {
					matches = append(matches, v)
				}
			}
		}
		slices.SortFunc(matches, model.CompareJavaStrings)
		return matches
	}
	tagAttrs := map[string]bool{}
	for _, tag := range r.Tags {
		for key := range tag.Attributes {
			tagAttrs[key] = true
		}
	}
	bind("hasTag", func(name string) bool { initAttributes(); return slices.Contains(tagNames, name) })
	bind("hasAnyTag", func() bool { initAttributes(); return len(tagNames) > 0 })
	bind("hasTagAttr", func(key string) bool { initAttributes(); return tagAttrs[key] })
	bind("isInAnyGroup", func() bool { initAttributes(); return len(groups) > 0 || r.NullUserGroup })
	bind("isInAnyRole", func() bool { initAttributes(); return len(roles) > 0 })
	displayAttrs := maps.Clone(tagAttrs)
	delete(displayAttrs, "_type")
	delete(displayAttrs, "_matchType")
	withoutName := func(keys []string) []string {
		return slices.DeleteFunc(keys, func(s string) bool { return s == "_name" })
	}
	collections := map[string][]string{
		"tagNames": tagNames, "tagAttrNames": slices.SortedFunc(maps.Keys(displayAttrs), model.CompareJavaStrings),
		"ugNames": groups, "urNames": roles, "ugAttrNames": withoutName(slices.Sorted(maps.Keys(groupValues))),
		"userAttrNames": withoutName(slices.Sorted(maps.Keys(user))),
	}
	attributes := map[string]func(string) []string{
		"tagAttr": tagValues, "ugAttr": func(k string) []string { return groupValues[k] },
		"userAttr": func(k string) []string {
			if v, ok := user[k]; ok {
				return []string{v}
			}
			return nil
		},
	}
	for _, base := range []string{"tagNames", "tagAttrNames", "ugNames", "urNames", "ugAttrNames", "userAttrNames", "tagAttr", "ugAttr", "userAttr"} {
		for _, variant := range []string{"", "Q", "Csv", "CsvQ"} {
			if base == "userAttr" && strings.HasPrefix(variant, "Csv") {
				continue
			}
			bind(base+variant, func(call goja.FunctionCall) goja.Value {
				initAttributes()
				values := collections[base]
				args := call.Arguments
				if lookup, ok := attributes[base]; ok {
					if len(args) == 0 {
						panic(c.vm.NewTypeError("%s requires an attribute name", base))
					}
					values = lookup(scriptText(args[0]))
					args = args[1:]
				}
				if strings.HasPrefix(variant, "Csv") {
					args = nil
				}
				return vmText(c.vm, formatScriptCSV(values, args, strings.HasSuffix(variant, "Q")))
			})
		}
	}
	nullable := func(s string) goja.Value {
		if s == "" {
			return goja.Null()
		}
		return vmText(c.vm, s)
	}
	bind("getClientIPAddress", func() goja.Value {
		if r.HasClientIP() {
			return vmText(c.vm, r.ClientIPAddress)
		}
		return goja.Null()
	})
	fields := []struct {
		name, value string
		specified   bool
	}{
		{"getClientType", r.ClientType, r.ClientTypeSpecified}, {"getAction", r.Action, r.ActionSpecified},
		{"getSessionId", r.SessionID, r.SessionIDSpecified}, {"getRequestData", r.RequestData, r.RequestDataSpecified},
	}
	for _, field := range fields {
		bind(field.name, func() goja.Value {
			if field.specified {
				return vmText(c.vm, field.value)
			}
			return nullable(field.value)
		})
	}
	bind("getCurrentTagType", func() goja.Value {
		if r.CurrentTag == nil {
			return goja.Null()
		}
		return c.vm.ToValue(r.CurrentTag.Type)
	})
	contextStrings := map[string]*goja.Object{}
	bind("getRequestContextAttribute", func(name string) goja.Value {
		if strings.TrimSpace(name) == "" || r.Context[name] == nil {
			return goja.Null()
		}
		if text, ok := r.Context[name].(string); ok {
			if prior := contextStrings[name]; prior != nil {
				return prior
			}
			value := scriptString(c.vm, text)
			contextStrings[name] = value
			return value
		}
		value := r.Context[name]
		return c.scriptStringWithIdentity(model.JavaValueString(value), model.ContextValueStringIdentity(value))
	})
	bind("isAccessTypeAny", r.IsAny)
	bind("isAccessTypeDelegatedAdmin", func() bool { return r.AccessType == "_admin" })
	for _, mode := range []string{"After", "Before", "Between"} {
		bind("isAccessTime"+mode, func(call goja.FunctionCall) goja.Value {
			start, end, zone := "", "", ""
			arg := func(i int) string {
				v := call.Argument(i)
				if goja.IsUndefined(v) || goja.IsNull(v) {
					return ""
				}
				return v.String()
			}
			switch mode {
			case "After":
				start, zone = arg(0), arg(1)
			case "Before":
				end, zone = arg(0), arg(1)
			default:
				start, end, zone = arg(0), arg(1), arg(2)
			}
			at := time.Now()
			if r.AccessTime != nil {
				at = r.AccessTime.Time
			}
			return c.vm.ToValue(inTimeRange(at, start, end, zone))
		})
	}
}

func (c *scriptContext) scriptStringWithIdentity(text string, identity model.JavaStringIdentity) *goja.Object {
	wrapper := scriptString(c.vm, text)
	if identity.Known() {
		wrapper.SetHostBindingReference(identity)
	}
	return wrapper
}

func formatScriptCSV(values []string, args []goja.Value, quoted bool) string {
	arg := func(i int, missing, null string) string {
		if i >= len(args) {
			return missing
		}
		if goja.IsNull(args[i]) {
			return null
		}
		return scriptText(args[i])
	}
	sep := arg(1, ",", "")
	open, close := "", ""
	if quoted {
		open = arg(2, "'", "")
		close = arg(3, open, open)
	}
	var b strings.Builder
	for i, v := range values {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(open)
		b.WriteString(v)
		b.WriteString(close)
	}
	if b.Len() > 0 {
		return b.String()
	}
	if len(args) > 0 && !goja.IsNull(args[0]) {
		return open + scriptText(args[0]) + close
	}
	return ""
}
