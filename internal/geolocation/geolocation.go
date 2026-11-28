// Package geolocation ports RangerFileBasedGeolocationProvider, its CSV store
// and range lookup from Apache Ranger 2.9.0. Databases are immutable and local:
// neither reading a definition nor looking up an address performs DNS or HTTP.
package geolocation

import (
	"bytes"
	"cmp"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/mmarti42/port/internal/model"
)

const ProviderClass = "org.apache.ranger.plugin.contextenricher.RangerFileBasedGeolocationProvider"

// The bytes are unchanged resources from the Ranger 2.9.0 plugins-common JAR.
//
//go:embed data/geo.txt data/geo_long.txt
var stock embed.FS

type Definition struct {
	Name     string        `json:"name"`
	Enricher string        `json:"enricher"`
	Options  StringOptions `json:"enricherOptions"`
}

// Gson's Map<String,String> accepts primitive option values, including the
// numeric polling intervals found in the unchanged Apache fixtures.
type StringOptions map[string]*string

func (o *StringOptions) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	result := make(StringOptions, len(raw))
	for key, value := range raw {
		var decoded any
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.UseNumber()
		if err := decoder.Decode(&decoded); err != nil {
			return err
		}
		if decoded == nil {
			result[key] = nil
			continue
		}
		var text string
		switch value := decoded.(type) {
		case string:
			text = value
		case bool:
			text = strconv.FormatBool(value)
		case json.Number:
			text = string(value)
		default:
			return fmt.Errorf("enricher option %q must be a primitive string value", key)
		}
		result[key] = &text
	}
	*o = result
	return nil
}

type ContextEnricher interface {
	EnrichContext(*model.AccessRequest) error
}
type Providers struct {
	providers []provider
	databases map[string]*database
}
type provider struct {
	path, prefix string
	database     *database
}
type database struct {
	attributes []string
	root       *node
}
type row struct {
	from, to int64
	values   []string
}
type node struct {
	row         row
	left, right *node
}

// New consumes the file-based provider definitions, retaining declaration
// order. ForceRead=false reuses the database for the exact FilePath from the
// preceding accepted generation. A failed reload retains a known database;
// an initial unreadable/invalid database returns an error before publication.
func New(definitions []json.RawMessage, previous *Providers) (*Providers, error) {
	result := &Providers{databases: make(map[string]*database)}
	if previous != nil {
		for path, db := range previous.databases {
			result.databases[path] = db
		}
	}
	for _, raw := range definitions {
		var header struct{ Enricher string }
		if err := json.Unmarshal(raw, &header); err != nil {
			return nil, err
		}
		if header.Enricher != ProviderClass {
			continue
		}
		var def Definition
		if err := json.Unmarshal(raw, &def); err != nil {
			return nil, err
		}
		if def.Enricher != ProviderClass {
			continue
		}
		path := option(def.Options, "FilePath")
		if strings.TrimSpace(path) == "" {
			path = "/etc/ranger/data/geo.txt"
		}
		force := boolean(def.Options, "ForceRead", true)
		db := result.databases[path]
		if db == nil || force {
			input, err := open(path)
			if err == nil {
				var loaded *database
				loaded, err = parse(input, boolean(def.Options, "IPInDotFormat", true))
				closeErr := input.Close()
				if err == nil {
					err = closeErr
				}
				if err == nil {
					db = loaded
					result.databases[path] = loaded
				}
			}
			if err != nil && db == nil {
				return nil, fmt.Errorf("geolocation %q FilePath %q: %w", def.Name, path, err)
			}
		}
		result.providers = append(result.providers, provider{path: path, prefix: option(def.Options, "geolocation.meta.prefix"), database: db})
	}
	return result, nil
}

func (p *Providers) Enrichers() []ContextEnricher {
	result := make([]ContextEnricher, 0, len(p.providers))
	for _, provider := range p.providers {
		result = append(result, provider)
	}
	return result
}

func option(options map[string]*string, key string) string {
	if value := options[key]; value != nil {
		return *value
	}
	return ""
}
func boolean(options map[string]*string, key string, defaultValue bool) bool {
	if value := options[key]; value != nil {
		return strings.EqualFold(*value, "true")
	}
	return defaultValue
}

func open(path string) (io.ReadCloser, error) {
	file, err := os.Open(path)
	if err == nil {
		return file, nil
	}
	name := ""
	switch path {
	case "/etc/ranger/geo/geo.txt":
		name = "data/geo.txt"
	case "/etc/ranger/geo/geo_long.txt":
		name = "data/geo_long.txt"
	}
	if name == "" {
		return nil, err
	}
	data, err := stock.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (p *Providers) EnrichContext(request *model.AccessRequest) error {
	if p == nil || strings.TrimSpace(request.ClientIPAddress) == "" {
		return nil
	}
	ip, ok := ipNumber(request.ClientIPAddress)
	if !ok {
		return nil
	}
	for _, provider := range p.providers {
		provider.enrich(request, ip)
	}
	return nil
}
func (p provider) EnrichContext(request *model.AccessRequest) error {
	if strings.TrimSpace(request.ClientIPAddress) == "" {
		return nil
	}
	if ip, ok := ipNumber(request.ClientIPAddress); ok {
		p.enrich(request, ip)
	}
	return nil
}
func (p provider) enrich(request *model.AccessRequest, ip int64) {
	for focus := p.database.root; focus != nil; {
		if focus.row.from > ip {
			focus = focus.left
			continue
		}
		if focus.row.to < ip {
			focus = focus.right
			continue
		}
		if request.Context == nil {
			request.Context = make(map[string]any)
		}
		for index, value := range focus.row.values {
			if index >= len(p.database.attributes) {
				break
			}
			request.Context["LOCATION_"+p.prefix+p.database.attributes[index]] = value
		}
		return
	}
}

func parse(reader io.Reader, dot bool) (*database, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	db := &database{}
	metadata := false
	var rows []row
	for index, line := range lines {
		line = strings.TrimFunc(line, func(r rune) bool { return r <= 0x20 })
		if strings.HasPrefix(line, "#") {
			continue
		}
		// StringUtils.split drops empty fields; CSV quoting is not interpreted.
		var fields []string
		for _, field := range strings.Split(line, ",") {
			if field != "" {
				fields = append(fields, field)
			}
		}
		if !metadata {
			if len(fields) < 3 {
				return nil, fmt.Errorf("invalid metadata at line %d", index+1)
			}
			db.attributes = slices.Clone(fields[2:])
			metadata = true
			continue
		}
		if len(fields) < 3 {
			continue
		}
		from, valid, err := rangeNumber(fields[0], dot)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", index+1, err)
		}
		if !valid {
			continue
		}
		to, valid, err := rangeNumber(fields[1], dot)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", index+1, err)
		}
		if !valid || to < from {
			continue
		}
		rows = append(rows, row{from: from, to: to, values: slices.Clone(fields[2:])})
	}
	slices.SortFunc(rows, compareRows)
	rows = slices.CompactFunc(rows, func(a, b row) bool { return compareRows(a, b) == 0 })
	// DSW rebalancing gives the same complete tree as BinarySearchTree.java,
	// including which row wins if configured intervals overlap.
	dummy := &node{}
	tail := dummy
	for _, row := range rows {
		tail.right = &node{row: row}
		tail = tail.right
	}
	full := 1
	for full <= len(rows) {
		full = 2*full + 1
	}
	full /= 2
	rotate(dummy, len(rows)-full)
	for size := full; size > 1; size /= 2 {
		rotate(dummy, size/2)
	}
	db.root = dummy.right
	return db, nil
}
func compareRows(a, b row) int {
	if value := cmp.Compare(a.from, b.from); value != 0 {
		return value
	}
	if value := cmp.Compare(a.to, b.to); value != 0 {
		return value
	}
	if value := cmp.Compare(len(a.values), len(b.values)); value != 0 {
		return value
	}
	for index, value := range a.values {
		if order := slices.Compare(utf16.Encode([]rune(value)), utf16.Encode([]rune(b.values[index]))); order != 0 {
			return order
		}
	}
	return 0
}
func rotate(root *node, count int) {
	scanner := root
	for index := 0; index < count; index++ {
		child := scanner.right
		scanner.right = child.right
		scanner = child.right
		child.right = scanner.left
		scanner.left = child
	}
}

func rangeNumber(text string, dot bool) (int64, bool, error) {
	if dot {
		value, ok := ipNumber(text)
		return value, ok, nil
	}
	for _, char := range text {
		if char < '0' || char > '9' {
			return 0, false, nil
		}
	}
	if text == "" {
		return 0, false, nil
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("long IP %q: %w", text, err)
	}
	// unsignedIntToIPAddress(0) returns ""; Java InetAddress maps "" to loopback.
	if value == 0 {
		return 0x7f000001, true, nil
	}
	return int64(int32(uint32(value))), true, nil
}

// Java's accumulator shifts into a signed int before adding to long. Preserve
// this source behavior for IPv4 >=128.0.0.0. IPv6 validates but maps to zero;
// IPv4-mapped IPv6 is returned as IPv4 by InetAddress and is handled likewise.
func ipNumber(text string) (int64, bool) {
	if address, err := netip.ParseAddr(text); err == nil {
		address = address.Unmap()
		if !address.Is4() {
			return 0, true
		}
		bytes := address.As4()
		value := uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
		return int64(int32(value)), true
	}
	// InetAddress also accepts numeric IPv4 with one to four decimal segments.
	parts := strings.Split(text, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return 0, false
	}
	var value uint64
	for index, part := range parts {
		if part == "" {
			return 0, false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return 0, false
			}
		}
		number, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return 0, false
		}
		if index < len(parts)-1 {
			if number > 255 {
				return 0, false
			}
			value = value<<8 | number
		} else {
			bits := uint(8 * (5 - len(parts)))
			if number > uint64(1)<<bits-1 {
				return 0, false
			}
			value = value<<bits | number
		}
	}
	return int64(int32(uint32(value))), true
}
