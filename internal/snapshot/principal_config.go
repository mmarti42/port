package snapshot

import (
	"encoding/json"
	"fmt"

	"github.com/mmarti42/port/internal/jtext"
	"github.com/mmarti42/port/internal/model"
)

// Ranger accepts comma-separated, exact names in these two configuration keys.
// Other plugin settings are parsed as regex source, files, URLs or nested JSON;
// their own parsers must support a literal unpaired code unit before accepting it.
type serviceConfig map[string]*string

func (c *serviceConfig) UnmarshalJSON(raw []byte) error {
	var fields map[string]*jtext.String
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if fields == nil {
		*c = nil
		return nil
	}
	next := make(serviceConfig, len(fields))
	for name, text := range fields {
		if text == nil {
			next[name] = nil
			continue
		}
		value := string(*text)
		if jtext.HasUnpaired(value) && name != model.SuperUsersConfig && name != model.SuperGroupsConfig {
			return fmt.Errorf("configuration %q contains an unsupported unpaired UTF-16 code unit", name)
		}
		next[name] = &value
	}
	*c = next
	return nil
}
func (c serviceConfig) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	next := make(map[string]*jtext.String, len(c))
	for k, v := range c {
		if v == nil {
			next[k] = nil
		} else {
			n := jtext.String(*v)
			next[k] = &n
		}
	}
	return json.Marshal(next)
}
