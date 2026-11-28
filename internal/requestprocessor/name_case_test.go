package requestprocessor

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"unicode/utf8"
)

func TestJDK17PrincipalCase(t *testing.T) {
	file, err := os.Open("../../testdata/greenplum/requestprocessor/name_case.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	z, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var fixture struct {
		ScalarCount int
		Digest      string
		Strings     [][2]string
	}
	if err := json.NewDecoder(z).Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	n := 0
	for cp := rune(0); cp <= utf8.MaxRune; cp++ {
		if cp >= 0xd800 && cp <= 0xdfff {
			continue
		}
		for _, upper := range []bool{false, true} {
			digest.Write([]byte(javaNameCase(string(cp), upper)))
			digest.Write([]byte{0xff})
		}
		n++
	}
	if n != fixture.ScalarCount || hex.EncodeToString(digest.Sum(nil)) != fixture.Digest {
		t.Error("JDK scalar upper/lower fingerprints differ")
	}
	misses := 0
	for _, row := range fixture.Strings {
		if actual := javaNameCase(row[0], false); actual != row[1] {
			if misses < 85 {
				t.Errorf("%q: got %q; JDK %q", row[0], actual, row[1])
			}
			misses++
		}
	}
	t.Logf("JDK17_CASE %d valid scalars x 2, %d contextual names, %d differences", n, len(fixture.Strings), misses)
	if misses > 0 {
		t.Fail()
	}
}
