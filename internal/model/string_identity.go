package model

// JavaStringIdentity is trusted in-memory evidence about one Java String
// reference. Its zero value is unknown. It is never accepted from JSON.
// Tokens have nonzero size so fresh objects cannot share a zero-size address.
type JavaStringIdentity struct{ token *javaStringToken }
type javaStringToken struct{ marker byte }

var (
	javaEmptyString = JavaStringIdentity{&javaStringToken{1}}
	javaTrueString  = JavaStringIdentity{&javaStringToken{2}}
	javaFalseString = JavaStringIdentity{&javaStringToken{3}}
)

func (id JavaStringIdentity) Known() bool { return id.token != nil }
func (id JavaStringIdentity) Same(other JavaStringIdentity) (same, known bool) {
	return id.token == other.token, id.Known() && other.Known()
}

// FreshJavaString records a proved new nonempty allocation, or JDK's canonical
// empty result from StringBuilder/StringLatin1.newString.
func FreshJavaString(value string) JavaStringIdentity {
	if value == "" {
		return javaEmptyString
	}
	return JavaStringIdentity{&javaStringToken{4}}
}

// JSONBooleanString records Jackson's JsonToken.VALUE_TRUE/FALSE text.
func JSONBooleanString(value bool) JavaStringIdentity {
	if value {
		return javaTrueString
	}
	return javaFalseString
}
