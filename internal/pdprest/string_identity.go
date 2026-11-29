package pdprest

import (
	"encoding/json"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
)

type httpStringIdentities struct {
	user    model.JavaStringIdentity
	action  model.JavaStringIdentity
	actions []model.JavaStringIdentity
}

// Observe token kinds before normalizeWire erases String/Boolean provenance.
// The supported HTTP decoder is Jackson 2.17.2: nonempty string/number token
// text is a fresh String; empty and Boolean token text is canonical.
func observeHTTPStringIdentities(wire map[string]any, read model.HTTPStringRead) httpStringIdentities {
	identity := func(value any) model.JavaStringIdentity {
		switch value := value.(type) {
		case string:
			return read.Value(value)
		case bool:
			return model.JSONBooleanString(value)
		case json.Number:
			return read.Value(value.String())
		default:
			return model.JavaStringIdentity{}
		}
	}
	var observed httpStringIdentities
	if user, ok := wire["user"].(map[string]any); ok {
		observed.user = identity(user["name"])
	}
	if access, ok := wire["access"].(map[string]any); ok {
		observed.action = identity(access["action"])
	}
	if accesses, ok := wire["accesses"].([]any); ok {
		observed.actions = nil
		for _, value := range accesses {
			var id model.JavaStringIdentity
			if access, ok := value.(map[string]any); ok {
				id = identity(access["action"])
			}
			observed.actions = append(observed.actions, id)
		}
	}
	return observed
}
func (p httpStringIdentities) bind(input any) {
	// Unknown DTO fields are ignored by Jackson. One endpoint's ignored field
	// must not overwrite the origin of the other endpoint's bound action.
	switch input.(type) {
	case *authz.Request:
		authz.BindHTTPStringIdentities(input, p.user, []model.JavaStringIdentity{p.action})
	case *authz.MultiRequest:
		authz.BindHTTPStringIdentities(input, p.user, p.actions)
	}
}
