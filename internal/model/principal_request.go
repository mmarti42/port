package model

import (
	"encoding/json"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
)

type principalResourceWire struct {
	Elements map[string]jtext.String `json:"elements"`
	Owner    *jtext.String           `json:"ownerUser"`
}

func (w principalResourceWire) model() AccessResource {
	r := AccessResource{}
	if w.Elements != nil {
		r.Elements = make(map[string]string, len(w.Elements))
		for k, v := range w.Elements {
			r.Elements[k] = string(v)
		}
	}
	if w.Owner != nil {
		s := string(*w.Owner)
		r.OwnerUser = &s
	}
	return r
}
func (r AccessResource) MarshalJSON() ([]byte, error) {
	var names map[string]jtext.String
	if r.Elements != nil {
		names = make(map[string]jtext.String, len(r.Elements))
		for k, v := range r.Elements {
			names[k] = jtext.String(v)
		}
	}
	return json.Marshal(principalResourceWire{Elements: names, Owner: (*jtext.String)(r.OwnerUser)})
}
func (r AccessRequest) MarshalJSON() ([]byte, error) {
	type alias AccessRequest
	var action *jtext.String
	if r.ActionSpecified || r.Action != "" {
		action = (*jtext.String)(&r.Action)
	}
	return json.Marshal(struct {
		alias
		User   jtext.String  `json:"user"`
		Groups jtext.Names   `json:"userGroups"`
		Roles  jtext.Names   `json:"userRoles"`
		Action *jtext.String `json:"action,omitempty"`
	}{alias(r), jtext.String(r.User), r.UserGroups, r.UserRoles, action})
}
func (c *Condition) UnmarshalJSON(raw []byte) error {
	var w struct {
		Type   string      `json:"type"`
		Values jtext.Names `json:"values"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return err
	}
	for _, s := range w.Values {
		if jtext.HasUnpaired(s) {
			return fmt.Errorf("condition %q source contains an unsupported literal unpaired UTF-16 char", w.Type)
		}
	}
	*c = Condition{w.Type, w.Values}
	return nil
}
