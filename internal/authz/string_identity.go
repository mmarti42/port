package authz

import "github.com/mmarti42/port/internal/model"

// BindHTTPStringIdentities is called only by the HTTP decoder after successful
// JSON binding. Ordinary native requests retain unknown reference identities.
func BindHTTPStringIdentities(input any, user model.JavaStringIdentity, actions []model.JavaStringIdentity) {
	switch request := input.(type) {
	case *Request:
		if request.Context != nil {
			request.Context.httpContextStrings = true
		}
		if request.User != nil {
			request.User.stringIdentity = user
		}
		if request.Access != nil && len(actions) > 0 {
			request.Access.stringIdentity = actions[0]
		}
	case *MultiRequest:
		if request.Context != nil {
			request.Context.httpContextStrings = true
		}
		if request.User != nil {
			request.User.stringIdentity = user
		}
		for i := range request.Accesses {
			if i < len(actions) {
				request.Accesses[i].stringIdentity = actions[i]
			}
		}
	}
}

func (ctx *Context) contextStringOrigins() *model.ContextStringOrigins {
	var origins *model.ContextStringOrigins
	for key, value := range ctx.AdditionalInfo {
		text, isString := value.(string)
		if value == nil || !model.CallerContextAttribute(key) || (!isString && key != "clientType" && key != "requestData") {
			continue
		}
		if origins == nil {
			origins = &model.ContextStringOrigins{}
		}
		var id model.JavaStringIdentity
		if isString {
			if specified, ok := ctx.nativeContextStrings[key]; ok {
				id = specified
			} else if ctx.httpContextStrings {
				id = model.FreshJavaString(text)
			} else {
				id = model.SharedJavaString()
			}
			if origins.Attributes == nil {
				origins.Attributes = make(map[string]model.JavaStringIdentity)
			}
			origins.Attributes[key] = id
		} else {
			// One toString call when the plugin initializes the request field.
			id = model.ContextValueStringIdentity(value)
		}
		switch key {
		case "clientType":
			origins.ClientType = id
		case "requestData":
			origins.RequestData = id
		}
	}
	return origins
}
