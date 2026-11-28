package requestprocessor

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
)

func TestJavaTransformStringOrigins(t *testing.T) {
	const corpusPath = "../../testdata/apache/requestprocessor/patterns_generated.json.gz"
	raw, err := os.ReadFile("../../testdata/apache/requestprocessor/transform_string_origins.json")
	if err != nil {
		t.Fatal(err)
	}
	var observed struct {
		JavaVersion, SourceSHA256, SameReferenceBits string
		Cases, SameReference, FreshReference         int
		Focused                                      []struct {
			Pattern, Input, Replacement string
			SameReference               bool
			ExpectedUTF16               []uint16
		}
	}
	if err := json.Unmarshal(raw, &observed); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(corpusPath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != observed.SourceSHA256 || observed.JavaVersion != "17.0.21+9" || observed.Cases != 315056 || len(observed.Focused) != 300 || observed.SameReference != 271428 || observed.FreshReference != 43628 {
		t.Fatal("allocation corpus changed")
	}
	file, err := os.Open(corpusPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var corpus struct {
		Cases []struct {
			Pattern, Input, Replacement string
			ExpectedUTF16               []uint16
		}
	}
	if err := json.NewDecoder(reader).Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	bits, err := base64.StdEncoding.DecodeString(observed.SameReferenceBits)
	if err != nil || len(bits) != (len(corpus.Cases)+7)/8 {
		t.Fatal("invalid identity bitset", err)
	}
	compiled := map[[2]string]*mapper{}
	check := func(pattern, replacement, input string, same bool, units []uint16) {
		t.Helper()
		key := [2]string{pattern, replacement}
		m := compiled[key]
		if m == nil {
			var err error
			m, err = newMapper(UsernameHandler, UsernameRegex, map[string]*string{UsernameHandler: str(RegexHandlerClass), RegexSeparator: str("~"), UsernameRegex: str("s~" + pattern + "~" + replacement + "~")})
			if err != nil {
				t.Fatal(err)
			}
			compiled[key] = m
		}
		before := model.FreshJavaString(input)
		identity := before
		value, err := m.transformTracked(input, &identity)
		actual, known := identity.Same(before)
		if err != nil || !known || actual != same || !slices.Equal(jtext.Units(value), units) {
			t.Fatalf("%q / %q / %q: same=%v known=%v value=%v err=%v, Java same=%v value=%v", pattern, replacement, input, actual, known, jtext.Units(value), err, same, units)
		}
	}
	sameCount := 0
	for i, row := range corpus.Cases {
		same := bits[i/8]&(1<<(i%8)) != 0
		if same {
			sameCount++
		}
		check(row.Pattern, row.Replacement, row.Input, same, row.ExpectedUTF16)
	}
	for _, row := range observed.Focused {
		check(row.Pattern, row.Replacement, row.Input, row.SameReference, row.ExpectedUTF16)
	}
	if len(corpus.Cases) != observed.Cases || sameCount != observed.SameReference || observed.FreshReference != observed.Cases-sameCount {
		t.Fatal("identity totals changed")
	}
	t.Logf("%d source allocation observations + %d focused paths", observed.Cases, len(observed.Focused))
}
