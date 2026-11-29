package tzdb

import (
	"bytes"
	_ "embed"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed jdk17-raw-offsets.txt
var referenceOffsets string

// JDKHistoricalZone describes java.util.TimeZone's pre-transition behavior.
// EST, HST, and MST are fixed-offset IDs in that API.
type JDKHistoricalZone struct {
	RawOffset int // seconds east of UTC
	Fixed     bool
}

var measuredZones = sync.OnceValue(func() map[string]JDKHistoricalZone {
	result := make(map[string]JDKHistoricalZone)
	for line := range strings.SplitSeq(strings.TrimSpace(referenceOffsets), "\n") {
		offset, ids, _ := strings.Cut(line, " ")
		seconds, err := strconv.Atoi(offset)
		if err != nil {
			panic("invalid embedded JDK raw offset: " + offset)
		}
		for id := range strings.FieldsSeq(ids) {
			result[id] = JDKHistoricalZone{RawOffset: seconds, Fixed: id == "EST" || id == "HST" || id == "MST"}
		}
	}
	return result
})

var initialLocal = time.Local
var initialLocalID = sync.OnceValue(func() string {
	name := initialLocal.String()
	if name == "Local" {
		path, err := filepath.EvalSymlinks("/etc/localtime")
		if err != nil {
			return ""
		}
		for _, base := range []string{"/usr/share/zoneinfo/", "/usr/share/lib/zoneinfo/", "/usr/lib/locale/TZ/", "/etc/zoneinfo/"} {
			if id, ok := strings.CutPrefix(filepath.ToSlash(path), base); ok {
				return id
			}
		}
		return ""
	}
	if !filepath.IsAbs(name) {
		return name // Go has already resolved TZ, including the optional colon.
	}
	// An absolute TZ may name an operator's replacement. Identify an extracted
	// release file by its ID and contents before using the reference offset.
	return pinnedFileID(name)
})

func pinnedFileID(path string) string {
	z, err := archive()
	if err != nil {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	for id := filepath.ToSlash(path); id != ""; {
		if _, known := measuredZones()[id]; known {
			expected, err := fs.ReadFile(z, id)
			if err != nil {
				return ""
			}
			if int64(len(expected)) != info.Size() {
				return ""
			}
			actual, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
			if err == nil && bytes.Equal(expected, actual) {
				return id
			}
			return ""
		}
		_, id, _ = strings.Cut(id, "/")
	}
	return ""
}

// HistoricalZone returns the measured JDK profile for this specific location.
// A ZONEINFO override or an arbitrary application-provided *time.Location
// can share its name with a stock zone and must retain its own transitions.
func HistoricalZone(loc *time.Location) (JDKHistoricalZone, bool) {
	name := loc.String()
	switch {
	case loc == time.UTC:
		return JDKHistoricalZone{Fixed: true}, true
	case loc == initialLocal:
		name = initialLocalID()
	default:
		pinned, ok := locations.Load(name)
		if !ok || pinned != loc {
			return JDKHistoricalZone{}, false
		}
	}
	zone, known := measuredZones()[name]
	return zone, known
}
