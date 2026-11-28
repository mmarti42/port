package requestprocessor

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestJDK17SigmaWordContexts(t *testing.T) {
	file, err := os.Open("../../testdata/greenplum/requestprocessor/name_sigma_words.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	z, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	observed, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	if len(observed) != 0x110000-0x800 {
		t.Fatalf("reference contains %d scalar values", len(observed))
	}
	index := 0
	for cp := rune(0); cp <= utf8.MaxRune; cp++ {
		if cp >= 0xd800 && cp <= 0xdfff {
			continue
		}
		s := string(cp)
		inputs := []string{"AΣ" + s + "A", "A" + s + "Σ", s + "Σ", "AΣ" + s, "AΣ1" + s + "1A", "AΣ'" + s, "AΣ" + s + "ͅ", "A" + s + "1Σ"}
		for i, name := range inputs {
			actual := javaNameCase(name, false)
			final := strings.HasPrefix(actual, "aς")
			if i == 1 || i == 2 || i == 7 {
				final = strings.HasSuffix(actual, "ς")
			}
			if final != (observed[index]&(1<<i) != 0) {
				t.Fatalf("%U in %q: JDK final-sigma=%t, Go result %q", cp, name, !final, actual)
			}
		}
		index++
	}
}
