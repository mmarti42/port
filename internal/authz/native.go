package authz

import (
	"encoding/json"
	"maps"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

// NativeRequest owns a typed embedded Request and its Java String references.
// Copies share read-only state. The mutable Request used by Authorize is never
// returned. Native callers with ordinary Go strings can still use Authorize.
type NativeRequest struct{ input Request }

// NativeString combines immutable text and its Java reference. Copying this
// value copies the reference. Its zero value specifies no replacement.
type NativeString struct {
	text string
	id   model.JavaStringIdentity
}

// NewNativeString is the programmatic equivalent of Java new String(text).
func NewNativeString(text string) NativeString {
	return NativeString{text: text, id: model.AllocatedJavaString()}
}

// DecodeNativeRequest accepts the JSON representation of the typed embedded
// DTO (user.name and access.action are strings). Each nonempty string token
// creates its own reference, as in Jackson readValue on bytes. HTTP scalar
// coercions and HTTP errors belong to the existing REST decoder.
func DecodeNativeRequest(raw []byte) (NativeRequest, error) {
	read := model.BeginJSONStringRead()
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return NativeRequest{}, err
	}
	if req.User != nil && req.User.nameSpecified {
		req.User.stringIdentity = read.Value(req.User.Name)
	}
	if req.Access != nil && req.Access.actionSpecified {
		req.Access.stringIdentity = read.Value(req.Access.Action)
	}
	if ctx := req.Context; ctx != nil {
		ctx.nativeContextStrings = make(map[string]model.JavaStringIdentity)
		for key, value := range ctx.AdditionalInfo {
			if text, ok := value.(string); ok {
				ctx.nativeContextStrings[key] = read.Value(text)
			}
		}
	}
	return NativeRequest{input: req}, nil
}

// A successful rebind replaces the entire snapshot. On error the previous
// text and references remain together.
func (r *NativeRequest) UnmarshalJSON(raw []byte) error {
	next, err := DecodeNativeRequest(raw)
	if err == nil {
		*r = next
	}
	return err
}

// The wire representation contains values only. A subsequent parse constructs
// new references even when the programmatic input reused a single object.
func (r NativeRequest) MarshalJSON() ([]byte, error) { return json.Marshal(r.input) }

// UserName returns the original reference, suitable for passing to another
// field as a Java caller would do with request.getUser().getName().
func (r NativeRequest) UserName() NativeString {
	if r.input.User == nil {
		return NativeString{}
	}
	return NativeString{r.input.User.Name, r.input.User.stringIdentity}
}

// NativeStrings describes programmatic String assignments before authorize.
// A field assignment copies both the new text and its reference together.
type NativeStrings struct {
	UserName, Action NativeString
	AdditionalInfo   map[string]NativeString
}

func (r NativeRequest) WithStrings(fields NativeStrings) NativeRequest {
	if fields.UserName.id.Known() {
		var user User
		if r.input.User != nil {
			user = *r.input.User
		}
		user.Name, user.stringIdentity, user.nameSpecified = fields.UserName.text, fields.UserName.id, true
		r.input.User = &user
	}
	if fields.Action.id.Known() {
		var access Access
		if r.input.Access != nil {
			access = *r.input.Access
		}
		access.Action, access.stringIdentity, access.actionSpecified = fields.Action.text, fields.Action.id, true
		r.input.Access = &access
	}
	if len(fields.AdditionalInfo) > 0 {
		var ctx Context
		if r.input.Context != nil {
			ctx = *r.input.Context
		}
		values := make(map[string]any, len(ctx.AdditionalInfo)+len(fields.AdditionalInfo))
		ids := make(map[string]model.JavaStringIdentity, len(ctx.nativeContextStrings)+len(fields.AdditionalInfo))
		maps.Copy(values, ctx.AdditionalInfo)
		maps.Copy(ids, ctx.nativeContextStrings)
		updated := false
		for key, v := range fields.AdditionalInfo {
			if v.id.Known() {
				values[key], ids[key] = v.text, v.id
				updated = true
			}
		}
		if updated {
			ctx.AdditionalInfo, ctx.nativeContextStrings = values, ids
			r.input.Context = &ctx
		}
	}
	return r
}

func (r NativeRequest) Authorize(v policystore.View, service string) (Result, error) {
	return Authorize(v, service, r.input)
}

// AuthorizeWithStrings applies explicit native String assignments for this
// call only. The caller's mutable DTO never acquires reference metadata.
func AuthorizeWithStrings(v policystore.View, service string, req Request, fields NativeStrings) (Result, error) {
	return (NativeRequest{input: req}).WithStrings(fields).Authorize(v, service)
}
