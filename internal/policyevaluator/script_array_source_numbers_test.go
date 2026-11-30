package policyevaluator

import (
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Replay the same binary64 inputs as the release oracle ArraySourceNumbers.
func TestArraySourceNumberSpellings(t *testing.T) {
	digest := sha256.New()
	observe := func(bits uint64) {
		fmt.Fprintf(digest, "%x\t[%s]\n", bits, rhinoSourceNumber(math.Float64frombits(bits)))
	}
	for i := uint64(0); i < 1024; i++ {
		observe(i)
		observe(i ^ (1 << 63))
	}
	for exponent := range 2048 {
		for delta := -2; delta <= 2; delta++ {
			observe(uint64(exponent)<<52 + uint64(delta))
		}
	}
	for exponent := -323; exponent <= 308; exponent++ {
		n, err := strconv.ParseFloat("1e"+strconv.Itoa(exponent), 64)
		if err != nil {
			t.Fatal(err)
		}
		for delta := -4; delta <= 4; delta++ {
			observe(math.Float64bits(n) + uint64(delta))
		}
	}
	random := uint64(1541)
	for range 32768 {
		random ^= random << 13
		random ^= random >> 7
		random ^= random << 17
		observe(random)
	}
	ref, err := os.ReadFile("../../testdata/greenplum/requestscripts/array-source/number-digest.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", digest.Sum(nil)); got != strings.TrimSpace(string(ref)) {
		t.Fatalf("number spellings SHA-256 %s, Rhino %s", got, ref)
	}
}
