package policystore

import "os"

// LoadFiles installs a full local snapshot with optional roles, tags and users.
func (s *Store) LoadFiles(policies, roles, tags, users string) error {
	var d Documents
	for _, entry := range []struct {
		path string
		dest *[]byte
	}{
		{policies, &d.Policies}, {roles, &d.Roles}, {tags, &d.Tags}, {users, &d.UserStore},
	} {
		if entry.path != "" {
			b, err := os.ReadFile(entry.path)
			if err != nil {
				return err
			}
			*entry.dest = b
		}
	}
	return s.InstallDocuments(d)
}
