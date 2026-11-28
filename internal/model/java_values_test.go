package model

import (
	"encoding/json"
	"math"
	"strconv"
	"testing"
)

func TestJavaValueMapNumberModesAndResourceEcho(t *testing.T) {
	data := json.RawMessage(`{"n":9007199254740993,"d":123.0,"nested":{"z":4,"a":[false,null,3.0],"z":5}}`)
	for _, tc := range []struct {
		gson            bool
		integer, nested string
	}{
		{false, "9007199254740993", "{z=5, a=[false, null, 3.0]}"},
		{true, "9.007199254740992E15", "{z=5.0, a=[false, null, 3.0]}"},
	} {
		fields, err := JavaValueMap(data, tc.gson)
		if err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string]string{"n": tc.integer, "nested": tc.nested, "d": "123.0"} {
			if got := JavaValueString(fields[key]); got != want {
				t.Errorf("key %s with Gson %t: got %q, want %q", key, tc.gson, got, want)
			}
		}
		if !tc.gson {
			raw, err := json.Marshal(fields["nested"])
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != `{"z":5,"a":[false,null,3.0]}` {
				t.Fatalf("resource echo: %s", raw)
			}
		}
	}
}

func TestJava17DoubleFormatting(t *testing.T) {
	// Captured from Double.toString in the release oracle's OpenJDK.
	for input, want := range map[string]string{
		"1e23": "9.999999999999999E22", "5e-324": "4.9E-324", "1e-323": "1.0E-323",
		"1.5e-323": "1.5E-323", "2e-323": "2.0E-323", "1e-320": "1.0E-320",
		"1.23456789000000013e18": "1.23456789000000026E18", "6.608827706258938e17": "6.6088277062589376E17",
		"1.0000000000000001e18": "1.00000000000000013E18", "5.377173219221784e18": "5.3771732192217836E18",
		"1e25": "1.0E25", "1e100": "1.0E100", "1e300": "1.0E300", "-0.0": "-0.0",
		"1.7976931348623157e308": "1.7976931348623157E308", "2.2250738585072014e-308": "2.2250738585072014E-308",
		"1.152921504606847e18": "1.15292150460684698E18", "9.223372036854776e18": "9.223372036854776E18",
		"1.0000000000000001e-5": "1.0E-5", "3.141592653589793": "3.141592653589793",
	} {
		v, err := strconv.ParseFloat(input, 64)
		if err != nil {
			t.Fatal(err)
		}
		if got := javaFloatString(v); got != want {
			t.Errorf("%s: got %q, want %q", input, got, want)
		}
	}
	for bits, want := range map[uint64]string{
		0x4530000000000004: "1.9342813113834083E25",
		0x0a:               "4.9E-323", 0x0c: "5.9E-323", 0x0e: "6.9E-323", 0x10: "7.9E-323", 0x12: "8.9E-323",
		0x20: "1.58E-322", 0x80: "6.32E-322", 0x800: "1.0118E-320", 0x4000: "8.0948E-320",
	} {
		if got := javaFloatString(math.Float64frombits(bits)); got != want {
			t.Errorf("subnormal %x: got %q, want %q", bits, got, want)
		}
	}
}
