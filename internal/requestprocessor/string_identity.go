package requestprocessor

import (
	"errors"
	"fmt"
	"github.com/mmarti42/port/internal/model"
)

// Matcher.replaceAll returns its original String if find() fails, and the
// StringBuilder result after a successful replacement, even for $0/$1 or an
// empty insertion which leaves the characters unchanged.
func (m *mapper) transformTracked(value string, identity *model.JavaStringIdentity) (string, error) {
	for _, rule := range m.rules {
		if rule.invalid {
			break
		}
		var matched bool
		var updated string
		var err error
		if identity == nil {
			updated, err = rule.replaceAll(value)
		} else {
			updated, err = rule.replaceTracked(value, true, &matched)
		}
		if errors.Is(err, errReplacement) || errors.Is(err, errJavaRefBounds) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("name mapping regex execution: %w", err)
		}
		if identity != nil && matched {
			*identity = model.FreshJavaString(updated)
		}
		value = updated
	}
	return value, nil
}

func replacementMatched(trace []*bool) {
	if len(trace) > 0 && trace[0] != nil {
		*trace[0] = true
	}
}
