package policystore

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/model"
)

// Resource parses RangerResourceNameParser's type:parent/child form.
// Escapes apply to one character, and unescaped slashes in the last element
// belong to its value. The service definition supplies the hierarchy.
func (v View) Resource(name string) (model.AccessResource, error) {
	if v.state == nil {
		return model.AccessResource{}, ErrNotReady
	}
	kind, value, ok := strings.Cut(name, ":")
	def := v.state.policySource.ServiceDef
	tree := make(map[string]string, len(def.Resources))
	for _, d := range def.Resources {
		tree[d.Name] = d.Parent
	}
	if _, known := tree[kind]; !known {
		return model.AccessResource{}, fmt.Errorf("%s: resource type not found", kind)
	}
	if !ok || strings.TrimSpace(value) == "" {
		return model.AccessResource{}, errors.New("invalid resource - empty")
	}
	var path []string
	for p := kind; p != ""; p = tree[p] {
		path = append(path, p)
	}
	slices.Reverse(path)
	elements := make(map[string]string, len(path))
	var part strings.Builder
	n := 0
	escaped := false
	for _, r := range value {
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
		part.WriteRune(r)
		escaped = false
	}
	if n != len(path)-1 {
		return model.AccessResource{}, fmt.Errorf("invalid resource %q - does not match template %q", value, strings.Join(path, "/"))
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
