package policyevaluator

import (
	"slices"
	"strings"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/requestprocessor"
)

type filenameToken struct {
	operator byte
	literal  string
	units    []uint16
}

// Ranger's wildcard resource matchers use Commons IO FilenameUtils.wildcardMatch.
// After '*' that implementation searches only for a literal token. A following
// '?' instead advances one Java char from the current position and clears '*'.
func filenameTokens(pattern string) []filenameToken {
	var tokens []filenameToken
	for pattern != "" {
		switch pattern[0] {
		case '*':
			pattern = strings.TrimLeft(pattern, "*")
			if pattern == "" || pattern[0] != '?' {
				tokens = append(tokens, filenameToken{operator: '*'})
			}
		case '?':
			tokens = append(tokens, filenameToken{operator: '?'})
			pattern = pattern[1:]
		default:
			i := strings.IndexAny(pattern, "*?")
			if i < 0 {
				i = len(pattern)
			}
			literal := pattern[:i]
			tokens = append(tokens, filenameToken{literal: literal, units: jtext.Units(literal)})
			pattern = pattern[i:]
		}
	}
	return tokens
}

func (token filenameToken) matchesLiteral(units []uint16, ignoreCase bool) bool {
	if len(units) < len(token.units) {
		return false
	}
	region := units[:len(token.units)]
	if slices.Equal(region, token.units) {
		return true
	}
	if !ignoreCase {
		return false
	}
	for i, u := range token.units {
		v := region[i]
		if u >= 128 || v >= 128 {
			return requestprocessor.EqualFoldJava(jtext.FromUnits(region), token.literal)
		}
		if u >= 'A' && u <= 'Z' {
			u += 'a' - 'A'
		}
		if v >= 'A' && v <= 'Z' {
			v += 'a' - 'A'
		}
		if u != v {
			return false
		}
	}
	return true
}

func matchesFilename(tokens []filenameToken, text string, ignoreCase bool) bool {
	units := jtext.Units(text)
	tokenIndex, offset := 0, 0
	retryToken, retryOffset := -1, 0
	for {
		if tokenIndex == len(tokens) {
			if offset == len(units) {
				return true
			}
		} else {
			token := tokens[tokenIndex]
			switch {
			case token.operator == '*':
				tokenIndex++
				if tokenIndex == len(tokens) {
					return true
				}
				retryToken, retryOffset = tokenIndex, offset
				continue
			case token.operator == '?' && offset < len(units):
				tokenIndex++
				offset++
				continue
			case token.operator == 0 && token.matchesLiteral(units[offset:], ignoreCase):
				tokenIndex++
				offset += len(token.units)
				continue
			}
		}
		if retryToken < 0 || retryOffset == len(units) {
			return false
		}
		retryOffset++
		tokenIndex, offset = retryToken, retryOffset
	}
}
