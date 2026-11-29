package model

import "sync/atomic"

// JavaStringIdentity is trusted in-memory evidence about one Java String
// reference. Its zero value is unknown. It is never accepted from JSON.
// Tokens have nonzero size so fresh objects cannot share a zero-size address.
type JavaStringIdentity struct{ token *javaStringToken }
type javaStringToken struct {
	marker   byte
	interned string
	sequence uint64
}

const (
	publishedOpaque = 7
	httpFresh       = 8
)

var lastPublication atomic.Uint64

// Reserve one epoch per opaque snapshot. Saturation makes any subsequent
// snapshot unknown without affecting identities already observed by readers.
func nextPublication() uint64 {
	for {
		previous := lastPublication.Load()
		if previous == ^uint64(0) {
			return 0
		}
		if lastPublication.CompareAndSwap(previous, previous+1) {
			return previous + 1
		}
	}
}

var (
	javaEmptyString = JavaStringIdentity{&javaStringToken{marker: 1}}
	javaTrueString  = JavaStringIdentity{&javaStringToken{marker: 2}}
	javaFalseString = JavaStringIdentity{&javaStringToken{marker: 3}}
)

func (id JavaStringIdentity) Known() bool { return id.token != nil }
func (id JavaStringIdentity) Same(other JavaStringIdentity) (same, known bool) {
	known = id.Known() && other.Known()
	if !known {
		return false, false
	}
	if id.token == other.token {
		return true, true
	}
	if id.token.marker == publishedOpaque || other.token.marker == publishedOpaque {
		published, http := id.token, other.token
		if published.marker != publishedOpaque {
			published, http = http, published
		}
		// A published String already exists before the HTTP body starts being
		// read. A proved fresh value allocated by that later parser cannot alias
		// it. Overlapping publication and all ordinary native inputs stay unknown.
		if http.marker == httpFresh && published.sequence != 0 && published.sequence <= http.sequence {
			return false, true
		}
		return false, false
	}
	if id.token.marker == 6 || other.token.marker == 6 {
		return false, false
	}
	a, ak := id.internedValue()
	b, bk := other.internedValue()
	return ak && bk && a == b, true
}

// Compare text only after BOTH references were proved interned by their
// decoder. This models String.intern without retaining an unbounded pool.
func (id JavaStringIdentity) internedValue() (string, bool) {
	if id.token == nil {
		return "", false
	}
	switch id.token.marker {
	case 1:
		return "", true
	case 2:
		return "true", true
	case 3:
		return "false", true
	case 5:
		return id.token.interned, true
	}
	return "", false
}

func javaInternedString(value string) JavaStringIdentity {
	switch value {
	case "":
		return javaEmptyString
	case "true":
		return javaTrueString
	case "false":
		return javaFalseString
	}
	return JavaStringIdentity{&javaStringToken{marker: 5, interned: value}}
}

// FreshJavaString records a proved new nonempty allocation, or JDK's canonical
// empty result from StringBuilder/StringLatin1.newString.
func FreshJavaString(value string) JavaStringIdentity {
	if value == "" {
		return javaEmptyString
	}
	return freshJavaStringReference()
}

func freshJavaStringReference() JavaStringIdentity {
	return JavaStringIdentity{&javaStringToken{marker: 4}}
}

// AllocatedJavaString models new String(value), including an explicitly
// allocated empty String, which differs from a decoded empty JSON string.
func AllocatedJavaString() JavaStringIdentity { return freshJavaStringReference() }

// SharedJavaString labels repeated uses of one native String. Its allocation
// and interning are unknown; two different labels cannot prove inequality.
func SharedJavaString() JavaStringIdentity {
	return JavaStringIdentity{&javaStringToken{marker: 6}}
}

// publishedOpaqueJavaString labels one immutable published name without
// claiming whether its retriever interned it or shared it with another object.
func publishedOpaqueJavaString(sequence uint64) JavaStringIdentity {
	return JavaStringIdentity{&javaStringToken{marker: publishedOpaque, sequence: sequence}}
}

// HTTPStringRead is private evidence captured BEFORE reading the request body.
// Client JSON cannot supply it. The decoder below must guarantee fresh String
// allocations for nonempty text; this is pinned to Jackson 2.17.2.
type HTTPStringRead struct{ sequence uint64 }

func BeginHTTPStringRead() HTTPStringRead { return BeginJSONStringRead() }

// BeginJSONStringRead captures when a Jackson-compatible decoder starts
// reading a typed String, whether invoked by HTTP or directly by the caller.
func BeginJSONStringRead() HTTPStringRead { return HTTPStringRead{lastPublication.Load()} }

func (read HTTPStringRead) Value(value string) JavaStringIdentity {
	if value == "" {
		return javaEmptyString
	}
	return JavaStringIdentity{&javaStringToken{marker: httpFresh, sequence: read.sequence}}
}

// ContextStringOrigins describes RangerAuthzPlugin's projections of additionalInfo.
// Requests supplied directly to the lower-level engine have no such evidence.
type ContextStringOrigins struct {
	ClientType, RequestData JavaStringIdentity
	Attributes              map[string]JavaStringIdentity
}

// JSONBooleanString records Jackson's JsonToken.VALUE_TRUE/FALSE text.
func JSONBooleanString(value bool) JavaStringIdentity {
	if value {
		return javaTrueString
	}
	return javaFalseString
}
