package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"maps"
	"math"
	"math/big"
	"math/bits"
	"slices"
	"strconv"
	"strings"
)

// JavaValueMap decodes the open-ended Map<String,Object> in a Ranger request.
// Jackson keeps integral numbers exact. Gson uses Double for untyped numbers in
// the release's lower-level policy-engine fixtures. Both retain nested map order.
func JavaValueMap(raw json.RawMessage, gson bool) (map[string]any, error) {
	value, err := parseJavaValue(raw, gson)
	if err != nil || value == nil {
		return nil, err
	}
	obj, ok := value.(javaObjectValue)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object")
	}
	return obj.fields, nil
}

func parseJavaValue(raw json.RawMessage, gson bool) (any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	safe, err := jtext.ShieldJSON(raw)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(safe))
	d.UseNumber()
	return readJavaValue(d, gson)
}

// Values in a nested LinkedHashMap retain insertion order, including when a
// duplicate key replaces its original value. Resource-permissions echoes the
// descriptor, so nested keys and typed numeric values also remain available
// to the JSON encoder.
type javaObjectValue struct {
	keys   []string
	fields map[string]any
}

func (v javaObjectValue) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range v.keys {
		if i != 0 {
			b.WriteByte(',')
		}
		key, err := jtext.Quote(k)
		if err != nil {
			return nil, err
		}
		b.Write(key)
		b.WriteByte(':')
		value, err := MarshalJavaValue(v.fields[k])
		if err != nil {
			return nil, err
		}
		b.Write(value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// MarshalJavaValue preserves untyped Java strings on resource-descriptor echoes.
func MarshalJavaValue(v any) ([]byte, error) {
	switch value := v.(type) {
	case string:
		return jtext.Quote(value)
	case map[string]any:
		if value == nil {
			return []byte("null"), nil
		}
		fields := make(map[string]json.RawMessage, len(value))
		for k, element := range value {
			raw, err := MarshalJavaValue(element)
			if err != nil {
				return nil, err
			}
			fields[k] = raw
		}
		return jtext.ObjectKeys(fields)
	case []any:
		if value == nil {
			return []byte("null"), nil
		}
		items := make([]json.RawMessage, len(value))
		for i, element := range value {
			raw, err := MarshalJavaValue(element)
			if err != nil {
				return nil, err
			}
			items[i] = raw
		}
		return json.Marshal(items)
	default:
		return json.Marshal(value)
	}
}

func readJavaValue(d *json.Decoder, gson bool) (any, error) {
	v, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch v := v.(type) {
	case json.Delim:
		if v == '[' {
			values := []any{}
			for d.More() {
				value, err := readJavaValue(d, gson)
				if err != nil {
					return nil, err
				}
				values = append(values, value)
			}
			_, err := d.Token()
			return values, err
		}
		if v != '{' {
			return nil, fmt.Errorf("unexpected JSON delimiter %q", v)
		}
		obj := javaObjectValue{fields: map[string]any{}}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			k := jtext.Unshield(key.(string))
			value, err := readJavaValue(d, gson)
			if err != nil {
				return nil, err
			}
			if _, ok := obj.fields[k]; !ok {
				obj.keys = append(obj.keys, k)
			}
			obj.fields[k] = value
		}
		_, err = d.Token()
		return obj, err
	case string:
		return jtext.Unshield(v), nil
	case json.Number:
		number := v.String()
		if !gson && !strings.ContainsAny(number, ".eE") {
			if number == "-0" {
				number = "0"
			}
			return json.Number(number), nil
		}
		value, err := strconv.ParseFloat(number, 64)
		if err != nil && !math.IsInf(value, 0) {
			return nil, err
		}
		return javaDouble(value), nil
	default:
		return v, nil
	}
}

type javaDouble float64

func (n javaDouble) MarshalJSON() ([]byte, error) {
	s := javaFloatString(float64(n))
	if math.IsInf(float64(n), 0) || math.IsNaN(float64(n)) {
		return json.Marshal(s)
	}
	return []byte(s), nil
}

func javaFloatString(n float64) string {
	switch {
	case math.IsNaN(n):
		return "NaN"
	case math.IsInf(n, 1):
		return "Infinity"
	case math.IsInf(n, -1):
		return "-Infinity"
	}
	abs := math.Abs(n)
	if abs != 0 && (abs < 0.001 || abs >= 1e7) {
		mantissa, e, _ := strings.Cut(javaScientific(n), "e")
		if !strings.Contains(mantissa, ".") {
			mantissa += ".0"
		}
		exponent, _ := strconv.Atoi(e)
		return mantissa + "E" + strconv.Itoa(exponent)
	}
	s := strconv.FormatFloat(n, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// The reference VM runs OpenJDK 17. Its Double.toString includes extra
// digits for binary integers within a signed long and avoids ties exactly
// halfway to an adjacent double. strconv uses the newer shortest-roundtrip rule.
func javaScientific(value float64) string {
	n := math.Abs(value)
	sign := ""
	if math.Signbit(value) {
		sign = "-"
	}
	if n >= 1<<53 && n < 1<<63 {
		u := uint64(n)
		_, exp := math.Frexp(n)
		var scale uint64 = 1
		if bits := exp - 55; bits > 0 {
			for (uint64(1)<<bits)/scale >= 10 {
				scale *= 10
			}
		}
		digits := strconv.FormatUint((u+scale/2)/scale*scale, 10)
		exp10 := len(digits) - 1
		digits = strings.TrimRight(digits, "0")
		if len(digits) > 1 {
			digits = digits[:1] + "." + digits[1:]
		}
		return sign + digits + "e" + strconv.Itoa(exp10)
	}
	candidate := strconv.FormatFloat(n, 'e', -1, 64)
	mantissa, decExponent, _ := strings.Cut(candidate, "e")
	if n >= 1<<63 && n < 1e27 {
		e, _ := strconv.Atoi(decExponent)
		if digits, ok := javaLongQuotient(n, e); ok {
			return sign + digits
		}
	}
	if len(mantissa) == 1 && mantissa != "1" {
		// Scientific notation prints at least two significant digits. In the
		// subnormal range the second digit can carry information.
		candidate = strconv.FormatFloat(n, 'e', 1, 64)
		mantissa, decExponent, _ = strings.Cut(candidate, "e")
	}
	word := math.Float64bits(n)
	frac := word & (1<<52 - 1)
	binaryExponent := int(word >> 52)
	powerOfTwo := frac == 0
	ulpExponent := binaryExponent - 1023 - 52
	if binaryExponent == 0 {
		powerOfTwo = frac&(frac-1) == 0
		ulpExponent = -1074
	}
	if !powerOfTwo {
		// A shortest decimal from strconv can be on a binary rounding boundary
		// only if it has the same power-of-two factor as half of one ULP.
		// For a target with an odd significand the boundary rounds elsewhere.
		if word&1 != 0 {
			return sign + candidate
		}
		digits := strings.ReplaceAll(mantissa, ".", "")
		coefficient, _ := strconv.ParseUint(digits, 10, 64)
		e, _ := strconv.Atoi(decExponent)
		if bits.TrailingZeros64(coefficient)+e-len(digits)+1 != ulpExponent-1 {
			return sign + candidate
		}
	}
	// Most decimal candidates lie strictly between the rounding boundaries.
	// A comparison of exact rationals avoids any precision loss at a tie.
	exact := new(big.Rat).SetFloat64(n)
	spacing := n - math.Nextafter(n, 0)
	divisor := int64(2)
	if binaryExponent == 0 && powerOfTwo {
		divisor = 4
	}
	margin := new(big.Rat).Quo(new(big.Rat).SetFloat64(spacing), big.NewRat(divisor, 1))
	for p := strings.IndexByte(candidate, 'e') - 1; p < 18; p++ {
		decimal, _ := new(big.Rat).SetString(candidate)
		dist := new(big.Rat).Sub(exact, decimal)
		dist.Abs(dist)
		if dist.Cmp(margin) < 0 {
			break
		}
		candidate = strconv.FormatFloat(n, 'e', p, 64)
	}
	return sign + candidate
}

// OpenJDK 17 uses signed long arithmetic when the scaled quotient and
// ten times its divisor fit. Near an overflow, its final rounding can differ
// from the arbitrary-precision branch by one decimal digit.
func javaLongQuotient(n float64, e int) (string, bool) {
	if e < 0 || e > 26 {
		return "", false
	}
	word := math.Float64bits(n)
	fraction := word & (1<<52 - 1)
	significand := fraction | 1<<52
	shift := int(word>>52) - 1023 - 52 - e
	marginShift := shift - 1
	if fraction == 0 {
		marginShift--
	}
	scale := max(0, -marginShift)
	var divisor int64 = 1
	for i := 0; i < e; i++ {
		divisor *= 5
	}
	if bits.Len64(uint64(divisor)*10)+scale >= 64 || bits.Len64(significand)+shift+scale >= 64 {
		return "", false
	}
	divisor <<= scale
	numerator := int64(significand) << (shift + scale)
	if numerator < divisor {
		return "", false
	}
	margin := int64(1) << (marginShift + scale)
	var coefficient uint64
	for i := 0; i < 18; i++ {
		digit := numerator / divisor
		coefficient = coefficient*10 + uint64(digit)
		numerator = 10 * (numerator % divisor)
		margin *= 10
		low := margin <= 0 || numerator < margin
		high := margin <= 0 || numerator+margin > divisor*10
		if i == 0 || !low && !high {
			continue
		}
		twiceDifference := 2*numerator - 10*divisor
		if high && (!low || twiceDifference > 0 || twiceDifference == 0 && coefficient%2 != 0) {
			coefficient++
		}
		digits := strconv.FormatUint(coefficient, 10)
		if len(digits) > i+1 {
			e++
		}
		digits = strings.TrimRight(digits, "0")
		if len(digits) > 1 {
			digits = digits[:1] + "." + digits[1:]
		}
		return digits + "e" + strconv.Itoa(e), true
	}
	return "", false
}

// JavaValueString implements Object.toString for the JSON values accepted by
// getRequestContextAttribute, resource owner and resource token substitution.
func JavaValueString(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case *RangerUserStore:
		return userStoreString(v)
	case RangerUserStore:
		return userStoreString(&v)
	case javaObjectValue:
		items := make([]string, 0, len(v.keys))
		for _, k := range v.keys {
			items = append(items, k+"="+JavaValueString(v.fields[k]))
		}
		return "{" + strings.Join(items, ", ") + "}"
	case javaDouble:
		return javaFloatString(float64(v))
	case float64:
		return javaFloatString(v)
	case []string:
		return "[" + strings.Join(v, ", ") + "]"
	case []any:
		items := make([]string, len(v))
		for i, e := range v {
			items[i] = JavaValueString(e)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case map[string]any:
		// A native Go map has no insertion order. Use stable keys when callers
		// supply it directly; JSON requests use the ordered object above.
		items := make([]string, 0, len(v))
		for _, k := range slices.SortedFunc(maps.Keys(v), CompareJavaStrings) {
			items = append(items, k+"="+JavaValueString(v[k]))
		}
		return "{" + strings.Join(items, ", ") + "}"
	default:
		return fmt.Sprint(v)
	}
}
