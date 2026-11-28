package policystore

import (
	"errors"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mmarti42/port/internal/model"
)

// buildResourceTemplates runs after hierarchy validation. RangerServiceDefHelper
// joins the path with the configured separator. RangerAuthzPlugin then constructs
// a new RangerResourceNameParser from that template with the default slash.
func buildResourceTemplates(def model.ServiceDef) map[string][]string {
	tree := make(map[string]string, len(def.Resources))
	for _, d := range def.Resources {
		tree[d.Name] = d.Parent
	}
	sep := "/"
	if opt := def.Options["rrnResourceSepChar"]; opt != "" {
		r, _ := utf8.DecodeRuneInString(opt)
		sep = string(r)
	}
	templates := make(map[string][]string, len(tree))
	for kind := range tree {
		var path []string
		for p := kind; p != ""; p = tree[p] {
			path = append(path, p)
		}
		slices.Reverse(path)
		templates[kind] = strings.Split(strings.Join(path, sep), "/")
	}
	return templates
}

// Resource parses RangerResourceNameParser's type:parent/child form.
// Escapes apply to one character, and unescaped slashes in the last element
// belong to its value.
func (v View) Resource(name string) (model.AccessResource, error) {
	if v.state == nil {
		return model.AccessResource{}, ErrNotReady
	}
	kind, value, ok := strings.Cut(name, ":")
	path, known := v.state.resourceTemplates[kind]
	if !known {
		return model.AccessResource{}, fmt.Errorf("AUTHZ-400-00-009: %s: resource type not found", kind)
	}
	if !ok || model.JavaBlank(value) {
		return model.AccessResource{}, errors.New("AUTHZ-400-00-016: invalid resource - empty")
	}
	elements := make(map[string]string, len(path))
	var part strings.Builder
	n := 0
	escaped := false
	for i := 0; i < len(value); {
		start := i
		r, nbytes := jtext.CodePoint(value[i:])
		i += nbytes
		if !escaped && r == '\\' {
			escaped = true
			continue
		}
		if !escaped && r == '/' && n < len(path)-1 {
			elements[path[n]] = part.String()
			part.Reset()
			n++
			continue
		}
		part.WriteString(value[start:i])
		escaped = false
	}
	if n != len(path)-1 {
		return model.AccessResource{}, fmt.Errorf("AUTHZ-400-00-017: invalid resource \"%s\" - does not match template \"%s\"", value, strings.Join(path, "/"))
	}
	elements[path[n]] = part.String()
	return model.AccessResource{Elements: elements}, nil
}

// SupportsTransform implements the resource-key check used by RangerAuthzPlugin.
func (v View) SupportsTransform(resource model.AccessResource, kind int) bool {
	if v.state == nil {
		return false
	}
	def := v.state.policySource.ServiceDef
	spec := def.DataMaskDef
	if kind == model.RowFilter {
		spec = def.RowFilterDef
	}
	if spec == nil {
		return false
	}
	base := make(map[string]string, len(def.Resources))
	for _, d := range def.Resources {
		base[d.Name] = d.Parent
	}
	children := make(map[string]bool, len(spec.Resources))
	for _, d := range spec.Resources {
		children[base[d.Name]] = true
	}
	for _, d := range spec.Resources {
		leaf := !children[d.Name]
		if d.IsValidLeaf != nil {
			leaf = *d.IsValidLeaf
		}
		if !leaf {
			continue
		}
		count := 0
		for name := d.Name; name != ""; name = base[name] {
			if _, ok := resource.Elements[name]; !ok {
				break
			}
			count++
			if base[name] == "" && count == len(resource.Elements) {
				return true
			}
		}
	}
	return false
}
