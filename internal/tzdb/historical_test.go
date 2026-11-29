package tzdb

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJDKRawOffsets(t *testing.T) {
	digest, err := os.ReadFile("../../testdata/greenplum/tag-dates/raw-offsets.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if len(measuredZones()) != 594 || fmt.Sprintf("%x", sha256.Sum256([]byte(referenceOffsets))) != strings.TrimSpace(string(digest)) {
		t.Fatal("raw offsets differ from the JDK reference")
	}
}

func TestHistoricalLocalAndCustomZones(t *testing.T) {
	// The runtime initializes the process-local TZ once. Each child exercises
	// the same lookup as a fresh PDP process with that environment.
	if expected := os.Getenv("RANGER_TEST_HISTORICAL_LOCAL"); expected != "" {
		profile, ok := HistoricalZone(time.Local)
		actual := "custom"
		if ok {
			actual = fmt.Sprint(profile.RawOffset)
		}
		if actual != expected {
			t.Fatalf("local %q: got %s, want %s", time.Local, actual, expected)
		}
		return
	}
	const name = "Africa/Windhoek"
	t.Setenv("ZONEINFO", "")
	z, err := LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := HistoricalZone(z); !ok || p.RawOffset != 3600 {
		t.Fatalf("stock %q: %+v, known %v", name, p, ok)
	}
	if p, ok := HistoricalZone(time.FixedZone(name, 1234)); ok {
		t.Fatalf("mistook caller's fixed zone for stock: %+v", p)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	zf, err := archive()
	if err != nil {
		t.Fatal(err)
	}
	writeTZ := func(zone string) {
		t.Helper()
		b, err := fs.ReadFile(zf, zone)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	subtest := func(tz, expected string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHistoricalLocalAndCustomZones$")
		t.Setenv("TZ", tz)
		cmd.Env = append(os.Environ(), "RANGER_TEST_HISTORICAL_LOCAL="+expected)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %s (%v)", tz, out, err)
		}
	}
	writeTZ(name)
	subtest(":"+name, "3600")
	subtest(path, "3600")
	writeTZ("Etc/GMT-3")
	subtest(path, "custom")
	t.Setenv("ZONEINFO", dir)
	override, err := LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := HistoricalZone(override); ok {
		t.Fatalf("mistook override for stock: %+v", p)
	}
	if _, offset := time.Date(1500, 1, 1, 0, 0, 0, 0, override).Zone(); offset != 3*3600 {
		t.Fatalf("replacement offset %d", offset)
	}
}
