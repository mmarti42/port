package policyevaluator

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

func TestRhinoFloat16Boundaries(t *testing.T) {
	golden, err := os.ReadFile("../../testdata/greenplum/requestscripts/math-f16round/numeric.sha256")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	var pair [16]byte
	var count int
	// Write Double.doubleToLongBits, including canonical NaN and the sign of zero.
	bits := func(x float64) uint64 {
		if math.IsNaN(x) {
			return 0x7ff8000000000000
		}
		return math.Float64bits(x)
	}
	measure := func(x float64) {
		for _, v := range []float64{x, -x} {
			binary.BigEndian.PutUint64(pair[:8], bits(v))
			binary.BigEndian.PutUint64(pair[8:], bits(roundRhinoFloat16(v)))
			digest.Write(pair[:])
			count++
		}
	}
	decode := func(i int) float64 {
		exponent, fraction := i>>10, i&1023
		if exponent == 0 {
			return math.Ldexp(float64(fraction), -24)
		}
		return math.Ldexp(float64(1024+fraction), exponent-25)
	}
	for i := 0; i < 0x7c00; i++ {
		lower, upper := decode(i), decode(i+1)
		midpoint := (lower + upper) / 2
		measure(lower)
		measure(math.Nextafter(midpoint, math.Inf(-1)))
		measure(midpoint)
		measure(math.Nextafter(midpoint, math.Inf(1)))
	}
	for i := 2048; i <= 4096; i++ {
		point := math.Ldexp(float64(i), -26)
		measure(math.Nextafter(point, math.Inf(-1)))
		measure(point)
		measure(math.Nextafter(point, math.Inf(1)))
	}
	for _, value := range []float64{math.SmallestNonzeroFloat64, 0x1p-1022, math.MaxFloat64, math.Inf(1), math.NaN()} {
		measure(value)
	}
	if got := fmt.Sprintf("%d %x", count, digest.Sum(nil)); got != strings.TrimSpace(string(golden)) {
		t.Fatalf("Rhino f16round observations: got %s, expected %s", got, golden)
	}
}
