package model

// JavaStringIdentity is trusted in-memory evidence about one Java String
// reference. Its zero value is unknown. It is never accepted from JSON.
// Tokens have nonzero size so fresh objects cannot share a zero-size address.
type JavaStringIdentity struct{ token *javaStringToken }
type javaStringToken struct {
	marker   byte
	interned string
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

// SharedJavaString labels repeated uses of one native String. Its allocation
// and interning are unknown; two different labels cannot prove inequality.
func SharedJavaString() JavaStringIdentity {
	return JavaStringIdentity{&javaStringToken{marker: 6}}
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
