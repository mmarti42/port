//go:build ignore

// Regenerate from the pinned PSF tzdata wheel. No network or Python needed.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"hash/crc32"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const wheelHash = "b683bd1b6659ddcd810ff02ad09ba821d4bf1065072805063eb35c49617905ac"

func main() {
	wheel := flag.String("wheel", "", "path to tzdata-2026.5-py2.py3-none-any.whl")
	dest := flag.String("out", "internal/tzdb", "output directory")
	flag.Parse()
	if err := generate(*wheel, *dest); err != nil {
		log.Fatal(err)
	}
}

func generate(path, dest string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != wheelHash {
		return fmt.Errorf("unexpected SHA-256 for tzdata 2026.5 wheel")
	}
	src, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}

	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	sort.Slice(src.File, func(i, j int) bool { return src.File[i].Name < src.File[j].Name })
	count := 0
	const prefix = "tzdata/zoneinfo/"
	for _, entry := range src.File {
		name, ok := strings.CutPrefix(entry.Name, prefix)
		if !ok || !fs.ValidPath(name) || entry.FileInfo().IsDir() {
			continue
		}
		data, err := fs.ReadFile(src, entry.Name)
		if err != nil {
			return err
		}
		if !bytes.HasPrefix(data, []byte("TZif")) {
			continue
		}
		if _, err := time.LoadLocationFromTZData(name, data); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		h := &zip.FileHeader{Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(data), CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data))}
		h.SetMode(0644)
		file, err := writer.CreateRaw(h)
		if err != nil {
			return err
		}
		if _, err = file.Write(data); err != nil {
			return err
		}
		count++
	}
	if err = writer.Close(); err != nil {
		return err
	}
	if err = os.MkdirAll(dest, 0755); err != nil {
		return err
	}
	for _, name := range []string{"LICENSE", "licenses/LICENSE_APACHE"} {
		data, err := fs.ReadFile(src, "tzdata-2026.5.dist-info/licenses/"+name)
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(dest, filepath.Base(name)), data, 0644); err != nil {
			return err
		}
	}
	if err = os.WriteFile(filepath.Join(dest, "zoneinfo.zip"), output.Bytes(), 0644); err != nil {
		return err
	}
	fmt.Printf("IANA 2026e: %d TZif files, SHA-256 %x\n", count, sha256.Sum256(output.Bytes()))
	return nil
}
