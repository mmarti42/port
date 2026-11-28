package kerberos

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// KerberosNameOracle computes the same digests on Locale.ENGLISH in the JDK.
func TestLowercaseAgainstJDK17(t *testing.T) {
	b, err := os.ReadFile("../../testdata/greenplum/kerberos/lower.sha256")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Fields(string(b))
	d := sha256.New()
	appendName := func(s string) { d.Write([]byte(lowerEnglish(s))); d.Write([]byte{0xff}) }
	for cp := rune(0); cp <= utf8.MaxRune; cp++ {
		if utf8.ValidRune(cp) {
			appendName(string(cp))
		}
	}
	if got := hex.EncodeToString(d.Sum(nil)); got != want[0] {
		t.Errorf("all Unicode scalars: %s want %s", got, want[0])
	}
	d.Reset()
	parts := []string{"", "A", "a", "Σ", "ς", "1", ".", "_", "-", ":", "'", "/", " ", "\u0301", "\u200d", "\uffff", "😀", "𐐀", "𐕰", "界"}
	for _, left := range parts {
		for _, right := range parts {
			for _, prefix := range []string{"", "A", "A1", "Σ"} {
				for _, suffix := range []string{"", "A", "1A", "Σ"} {
					appendName(prefix + left + "Σ" + right + suffix)
				}
			}
		}
	}
	if got := hex.EncodeToString(d.Sum(nil)); got != want[1] {
		t.Errorf("6400 sigma contexts: %s want %s", got, want[1])
	}
}
