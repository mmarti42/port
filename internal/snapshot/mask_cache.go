package snapshot

import (
	"bytes"
	"encoding/json"
)

// PolicyRefresher omits a null dataMaskInfo when saving a RangerDataMaskPolicyItem.
// On reload Gson constructs the same empty mask info as for an explicit {}.
// Keep the original bytes of other fields, including Java string keys and numbers.
func CacheMaskDefaults(raw []byte) ([]byte, error) {
	if !bytes.Contains(raw, []byte("null")) || (!bytes.Contains(raw, []byte("dataMaskInfo")) && !bytes.Contains(raw, []byte(`\u`))) {
		return raw, nil
	}
	type path map[string]path
	policies := path{"*": {"dataMaskPolicyItems": {"*": {"dataMaskInfo": nil}}}}
	repository := path{"policies": policies}
	root := path{"policies": policies, "tagPolicies": repository, "securityZones": {"*": repository}}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var cache []byte
	var walk func(path) error
	walk = func(fields path) error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token == nil {
			if fields == nil {
				if cache == nil {
					cache = bytes.Clone(raw)
				}
				copy(cache[decoder.InputOffset()-4:], "{  }")
			}
			return nil
		}
		if token != json.Delim('{') && token != json.Delim('[') {
			return nil
		}
		for decoder.More() {
			child, visit := fields["*"]
			if token == json.Delim('{') {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				if next, ok := fields[key.(string)]; ok {
					child, visit = next, true
				}
			}
			if visit {
				err = walk(child)
			} else {
				var skip discardJSON
				err = decoder.Decode(&skip)
			}
			if err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	if cache != nil {
		return cache, nil
	}
	return raw, nil
}

type discardJSON struct{}

func (*discardJSON) UnmarshalJSON([]byte) error { return nil }
