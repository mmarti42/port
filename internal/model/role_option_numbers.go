package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// ErrRoleOptionNumber signals a rejected role delivery. The policy and tag
// retrievals can still succeed independently of this role version.
var ErrRoleOptionNumber = errors.New("cannot decode Ranger Admin role option number")

const jacksonRoleDigits = 1000
const gsonNumberBuffer = 1024

type roleNumberLimit struct {
	digits            int
	streamingBoundary bool
}

func (e *roleNumberLimit) Error() string {
	return fmt.Sprintf("%s: number length %d exceeds Jackson's limit of %d", ErrRoleOptionNumber, e.digits, jacksonRoleDigits)
}
func (e *roleNumberLimit) Unwrap() error { return ErrRoleOptionNumber }

// Jackson's ReaderBasedJsonParser counts digits in the integer, fraction and
// exponent. An initial zero enters its slow path, which represents an absent
// fraction or exponent as -1 when resetting a floating-point token.
func jacksonRoleNumberDigits(n string) int {
	unsigned := strings.TrimPrefix(n, "-")
	fraction := strings.Contains(unsigned, ".")
	exponent := strings.ContainsAny(unsigned, "eE")
	digits := 0
	for i := 0; i < len(unsigned); i++ {
		if unsigned[i] >= '0' && unsigned[i] <= '9' {
			digits++
		}
	}
	if unsigned[0] == '0' && fraction != exponent {
		digits--
	}
	return digits
}

// Scan with JSON's tokenizer so digits inside quoted strings are never
// reinterpreted, including in object keys. The input belongs to one options
// object or value. Only Gson's very long numeric tokens require a new buffer.
func readRoleOptionNumbers(raw []byte, reader RoleReader) ([]byte, error) {
	if len(raw) <= jacksonRoleDigits {
		return raw, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var out bytes.Buffer
	start := 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		number, ok := t.(json.Number)
		if !ok || len(number) <= jacksonRoleDigits {
			continue
		}
		n := string(number)
		switch reader {
		case AdminRoleReader:
			if digits := jacksonRoleNumberDigits(n); digits > jacksonRoleDigits {
				singlePart := strings.Contains(n, ".") != strings.ContainsAny(n, "eE")
				return nil, &roleNumberLimit{digits: digits, streamingBoundary: digits == jacksonRoleDigits+1 && singlePart && strings.TrimPrefix(n, "-")[0] != '0'}
			}
		case EmbeddedRoleReader:
			if len(n) >= gsonNumberBuffer {
				end := int(d.InputOffset())
				out.Write(raw[start : end-len(n)])
				out.WriteByte('"')
				out.WriteString(n)
				out.WriteByte('"')
				start = end
			}
		}
	}
	if start == 0 {
		return raw, nil
	}
	out.Write(raw[start:])
	return out.Bytes(), nil
}

// Decode every options member, including duplicate keys later overwritten.
// ParseRangerRoles is source-neutral and is also used for the durable cache.
type adminRoleOptions struct{}

func (*adminRoleOptions) UnmarshalJSON(raw []byte) error {
	_, err := readRoleOptionNumbers(raw, AdminRoleReader)
	return err
}

func ParseAdminRoles(raw []byte) (*RangerRoles, error) {
	return ParseRetrievedRoles(raw, AdminRoleReader)
}

func decodeRoleOptionNumbers(raw []byte, roles []Role, reader RoleReader) error {
	if !hasLongRoleNumber(raw) {
		return nil
	}
	switch reader {
	case AdminRoleReader:
		var wire struct {
			RangerRoles []struct{ Options adminRoleOptions }
		}
		err := json.Unmarshal(raw, &wire)
		var limit *roleNumberLimit
		if errors.As(err, &limit) && limit.streamingBoundary && jacksonUsesReader(raw) {
			return fmt.Errorf("%w: outcome at the streaming parser boundary depends on Java's input buffer", ErrRoleOptionNumber)
		}
		return err
	case EmbeddedRoleReader:
		for i := range roles {
			for k, v := range roles[i].Options {
				typed, err := readRoleOptionNumbers(v, reader)
				if err != nil {
					return err
				}
				roles[i].Options[k] = typed
			}
		}
	}
	return nil
}

// A JSON number has at most three runs of digits. Avoid a second parse of
// normal role documents, even if the array of members is large.
func hasLongRoleNumber(raw []byte) bool {
	if len(raw) <= jacksonRoleDigits {
		return false
	}
	run := 0
	for _, b := range raw {
		if b < '0' || b > '9' {
			run = 0
			continue
		}
		run++
		if run >= jacksonRoleDigits/3 {
			return true
		}
	}
	return false
}

// JsonFactory.createParser(String) uses a Reader above 32 Ki UTF-16 units.
func jacksonUsesReader(raw []byte) bool {
	const max = 32768
	if len(raw) <= max {
		return false
	}
	units := 0
	for len(raw) > 0 {
		r, n := utf8.DecodeRune(raw)
		raw = raw[n:]
		units++
		if r > 0xffff {
			units++
		}
		if units > max {
			return true
		}
	}
	return false
}
