// Package tzdb resolves named civil time zones against the IANA release used
// by the Ranger verification JVM. The process-local zone remains Go's.
package tzdb

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed zoneinfo.zip
var data []byte

var archive = sync.OnceValues(func() (*zip.Reader, error) {
	return zip.NewReader(bytes.NewReader(data), int64(len(data)))
})
var locations sync.Map // name -> *time.Location, only for valid embedded TZif files

// LoadLocation gives an explicit ZONEINFO directory or stored ZIP precedence.
// An absent or unreadable override falls back to the pinned database. As with
// time.LoadLocation, an empty name selects UTC and Local keeps host settings.
func LoadLocation(name string) (*time.Location, error) {
	switch name {
	case "", "UTC":
		return time.UTC, nil
	case "Local":
		return time.Local, nil
	}
	if !fs.ValidPath(name) || !filepath.IsLocal(filepath.FromSlash(name)) || strings.Contains(name, "..") || strings.ContainsAny(name, "\\:") {
		return nil, fmt.Errorf("invalid time zone %q", name)
	}
	if path := os.Getenv("ZONEINFO"); path != "" {
		if loc := fromOverride(path, name); loc != nil {
			return loc, nil
		}
	}
	if loc, ok := locations.Load(name); ok {
		return loc.(*time.Location), nil
	}
	z, err := archive()
	if err != nil {
		return nil, err
	}
	buf, err := fs.ReadFile(z, name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %s", name)
	}
	loc, err := time.LoadLocationFromTZData(name, buf)
	if err != nil {
		return nil, err
	}
	stored, _ := locations.LoadOrStore(name, loc)
	return stored.(*time.Location), nil
}

func fromOverride(path, name string) *time.Location {
	var source fs.FS
	if strings.HasSuffix(path, ".zip") {
		z, err := zip.OpenReader(path)
		if err != nil {
			return nil
		}
		defer z.Close()
		source = &z.Reader
	} else {
		source = os.DirFS(path)
	}
	// time.LoadLocation's ZONEINFO format is a directory or uncompressed ZIP.
	f, err := source.Open(name)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 10<<20 {
		return nil
	}
	if h, ok := info.Sys().(*zip.FileHeader); ok && h.Method != zip.Store {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(f, (10<<20)+1))
	if err != nil || len(buf) > 10<<20 {
		return nil
	}
	loc, _ := time.LoadLocationFromTZData(name, buf)
	return loc
}
