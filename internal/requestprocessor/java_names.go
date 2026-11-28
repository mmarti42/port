package requestprocessor

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
)

//go:embed unicode17_names.json.gz
var javaNameData []byte

type unicodeNames struct {
	JavaVersion string
	Count       int
	Names       map[string]rune
	ByBlock     map[string][]rune
	UpperASCII  map[rune]string
}

var javaNames = sync.OnceValue(func() *unicodeNames {
	r, err := gzip.NewReader(bytes.NewReader(javaNameData))
	if err != nil {
		panic(err)
	}
	defer r.Close()
	var names unicodeNames
	if err = json.NewDecoder(r).Decode(&names); err != nil {
		panic(err)
	}
	return &names
})

// Character.codePointOf uses Java trim and Locale.ROOT uppercase. All JDK
// names are ASCII. The few non-ASCII inputs that uppercase to ASCII are taken
// from the same JDK. Other non-ASCII text cannot produce a canonical name.
func javaCodePointOf(raw string) (rune, bool) {
	names := javaNames()
	var normalized strings.Builder
	for _, c := range strings.TrimFunc(raw, func(r rune) bool { return r <= 0x20 }) {
		switch {
		case c > 127:
			upper, ok := names.UpperASCII[c]
			if !ok {
				return 0, false
			}
			normalized.WriteString(upper)
		case c >= 'a' && c <= 'z':
			normalized.WriteRune(c - 'a' + 'A')
		default:
			normalized.WriteRune(c)
		}
	}
	name := normalized.String()
	if cp, ok := names.Names[name]; ok {
		return cp, true
	}
	space := strings.LastIndexByte(name, ' ')
	if space < 0 {
		return 0, false
	}
	ranges := names.ByBlock[name[:space]]
	if ranges == nil {
		return 0, false
	}
	hex := name[space+1:]
	value, err := strconv.ParseUint(hex, 16, 32)
	if err != nil || value > 0x10ffff || hex != strings.ToUpper(strconv.FormatUint(value, 16)) {
		return 0, false
	}
	cp := rune(value)
	for i := 0; i < len(ranges); i += 2 {
		if cp >= ranges[i] && cp <= ranges[i+1] {
			return cp, true
		}
	}
	return 0, false
}
