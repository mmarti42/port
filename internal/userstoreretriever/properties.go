package userstoreretriever

import (
	"fmt"
	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

func fromFile(filename, resourceDir, attr string, ordered *model.RetrievedReferences) (attributes, error) {
	rows := make(attributes)
	data, err := readDataFile(filename, resourceDir)
	if err != nil {
		return rows, nil
	} // readProperties returns no entries on an unreadable source
	// Properties.load(InputStream) maps each input byte to an ISO-8859-1 code point.
	var text strings.Builder
	for _, b := range data {
		text.WriteRune(rune(b))
	}
	// readProperties publishes its temporary Properties only after load()
	// succeeds. A malformed Unicode escape discards the whole file.
	var order *propertyOrder
	if ordered != nil {
		order = &propertyOrder{}
	}
	props, err := loadProperties(text.String(), order)
	if err != nil {
		return rows, nil
	}
	for user, value := range props {
		rows[user] = map[string]string{attr: value}
	}
	if ordered != nil {
		names := order.names()
		// Properties.stringPropertyNames() enumerates into a HashMap. Ranger
		// iterates that map to fill GetFromDataFile's own default HashMap.
		model.JavaHashMapOrder(names)
		model.JavaHashMapOrder(names)
		ordered.Users = names
	}
	return rows, nil
}

func readDataFile(filename, resourceDir string) ([]byte, error) {
	if info, err := os.Stat(filename); err == nil && info.Mode().IsRegular() {
		if data, err := os.ReadFile(filename); err == nil {
			return data, nil
		}
	}
	if resourceDir == "" {
		return nil, fs.ErrNotExist
	}
	root, err := os.OpenRoot(resourceDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := filepath.ToSlash(filename)
	candidates := []string{strings.TrimPrefix(name, "/")}
	if !strings.HasPrefix(name, "/") {
		// Java first resolves getClass().getResource(name) against the
		// anonymous GetFromDataFile enricher's package, then against '/'.
		candidates = append([]string{path.Join("org/apache/ranger/plugin/contextenricher/externalretrievers", name)}, candidates...)
	}
	for _, candidate := range candidates {
		if !fs.ValidPath(candidate) {
			continue
		}
		if info, err := fs.Stat(root.FS(), candidate); err == nil && info.Mode().IsRegular() {
			return fs.ReadFile(root.FS(), candidate)
		}
	}
	return nil, fs.ErrNotExist
}

func properties(text string) (map[string]string, error) {
	return loadProperties(text, nil)
}

func loadProperties(text string, order *propertyOrder) (map[string]string, error) {
	values := make(map[string]string)
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimLeft(lines[i], " \t\f")
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		for {
			trimmed := strings.TrimRight(line, "\\")
			if (len(line)-len(trimmed))%2 == 0 {
				break
			}
			line = line[:len(line)-1]
			if i+1 == len(lines) {
				break
			}
			i++
			line += strings.TrimLeft(lines[i], " \t\f")
		}
		end := 0
		for end < len(line) {
			if line[end] == '\\' && end+1 < len(line) {
				end += 2
				continue
			}
			if strings.ContainsRune("=: \t\f", rune(line[end])) {
				break
			}
			end++
		}
		raw := strings.TrimLeft(line[end:], " \t\f")
		if len(raw) > 0 && (raw[0] == '=' || raw[0] == ':') {
			raw = raw[1:]
		}
		key, err := unescapeProperty(line[:end])
		if err != nil {
			return values, err
		}
		value, err := unescapeProperty(strings.TrimLeft(raw, " \t\f"))
		if err != nil {
			return values, err
		}
		if order != nil {
			_, exists := values[key]
			order.put(key, exists)
		}
		values[key] = value
	}
	return values, nil
}

func unescapeProperty(raw string) (string, error) {
	if !strings.Contains(raw, "\\") {
		return raw, nil
	}
	chars := []rune(raw)
	var units []uint16
	for i := 0; i < len(chars); i++ {
		c := chars[i]
		if c == '\\' && i+1 < len(chars) {
			i++
			c = chars[i]
			switch c {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'f':
				c = '\f'
			case 'u':
				if i+4 >= len(chars) {
					return "", fmt.Errorf("truncated Unicode escape")
				}
				unit, err := strconv.ParseUint(string(chars[i+1:i+5]), 16, 16)
				if err != nil {
					return "", fmt.Errorf("invalid Unicode escape")
				}
				units = append(units, uint16(unit))
				i += 4
				continue
			}
		}
		units = utf16.AppendRune(units, c)
	}
	return jtext.FromUnits(units), nil
}
