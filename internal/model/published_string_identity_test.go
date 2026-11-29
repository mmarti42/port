package model

import "testing"

func TestPublishedOpaqueStringOnlyExcludesLaterHTTPAllocation(t *testing.T) {
	published := publishedOpaqueJavaString(nextPublication())
	read := BeginHTTPStringRead()
	for _, http := range []JavaStringIdentity{read.Value("true"), read.Value("1")} {
		for _, pair := range [][2]JavaStringIdentity{{published, http}, {http, published}} {
			if same, known := pair[0].Same(pair[1]); !known || same {
				t.Fatal("preexisting name aliased later fresh HTTP value")
			}
		}
	}
	for _, other := range []JavaStringIdentity{FreshJavaString("true"), JSONBooleanString(true), JSONBooleanString(false), SharedJavaString(), publishedOpaqueJavaString(nextPublication()), {}, (HTTPStringRead{}).Value("x"), read.Value("")} {
		for _, pair := range [][2]JavaStringIdentity{{published, other}, {other, published}} {
			if _, known := pair[0].Same(pair[1]); known {
				t.Fatal("unproven alias became known")
			}
		}
	}
	if same, known := published.Same(published); !known || !same {
		t.Fatal("one published reference became unstable")
	}
}

func TestPublicationOverlappingHTTPReadRemainsUnknown(t *testing.T) {
	read := BeginHTTPStringRead()
	newPublication := publishedOpaqueJavaString(nextPublication())
	if _, known := newPublication.Same(read.Value("true")); known {
		t.Fatal("publication after request-read fence was assumed preexisting")
	}
}
