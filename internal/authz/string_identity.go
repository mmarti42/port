package authz

import "github.com/mmarti42/port/internal/model"

// BindHTTPStringIdentities is called only by the HTTP decoder after successful
// JSON binding. Ordinary native requests retain unknown reference identities.
func BindHTTPStringIdentities(input any, user model.JavaStringIdentity, actions []model.JavaStringIdentity) {
	switch request := input.(type) {
	case *Request:
		if request.User != nil {
			request.User.stringIdentity = user
		}
		if request.Access != nil && len(actions) > 0 {
			request.Access.stringIdentity = actions[0]
		}
	case *MultiRequest:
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
