package requestprocessor

import (
	"sync"

	"github.com/mmarti42/port/internal/jtext"
)

var javaIdentifierStart = sync.OnceValue(func() runeSet { return mustSet("p:javaJavaIdentifierStart") })
var javaIdentifierPart = sync.OnceValue(func() runeSet { return mustSet("p:javaJavaIdentifierPart") })

// JavaIdentifierName tests Character's char overloads as Rhino does, including
// identifier-ignorable controls and independent surrogate units.
func JavaIdentifierName(name string) bool {
	units := jtext.Units(name)
	if len(units) == 0 || !javaIdentifierStart().contains(rune(units[0])) {
		return false
	}
	for _, u := range units[1:] {
		if !javaIdentifierPart().contains(rune(u)) {
			return false
		}
	}
	return true
}
