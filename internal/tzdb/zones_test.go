package tzdb

import (
	"archive/zip"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPinnedAndOverriddenZone(t *testing.T) {
	const name = "America/Vancouver"
	at := time.Date(2027, 1, 5, 14, 0, 0, 0, time.UTC)
	check := func(want int) *time.Location {
		t.Helper()
		z, err := LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		_, got := at.In(z).Zone()
		if got != want {
			t.Fatalf("offset %d, want %d", got, want)
		}
		return z
	}
	t.Setenv("ZONEINFO", "")
	first := check(-7 * 3600)
	if first != check(-7*3600) {
		t.Fatal("location not cached")
	}
	for n, want := range map[string]*time.Location{"": time.UTC, "UTC": time.UTC, "Local": time.Local} {
		if loc, err := LoadLocation(n); err != nil || loc != want {
			t.Fatalf("special zone %q: %v, %v", n, loc, err)
		}
	}
	z, err := archive()
	if err != nil {
		t.Fatal(err)
	}
	utc, err := fs.ReadFile(z, "Etc/UTC")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("ZONEINFO", dir)
	check(-7 * 3600) // partial override lacks this zone
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, utc, 0644); err != nil {
		t.Fatal(err)
	}
	check(0)
	if err = os.WriteFile(path, []byte("invalid TZif"), 0644); err != nil {
		t.Fatal(err)
	}
	check(-7 * 3600)
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		zipPath := filepath.Join(dir, "override.zip")
		f, err := os.Create(zipPath)
		if err != nil {
			t.Fatal(err)
		}
		w := zip.NewWriter(f)
		dst, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = dst.Write(utc); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ZONEINFO", zipPath)
		if method == zip.Store {
			check(0)
		} else {
			check(-7 * 3600)
		}
	}
}
