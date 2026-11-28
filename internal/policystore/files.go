package policystore

import "os"

// LoadFiles installs a full local snapshot with optional roles, tags and users.
func (s *Store) LoadFiles(policies, roles, tags, users string) error {
	d, err := ReadFiles(policies, roles, tags, users)
	if err != nil {
		return err
	}
	return s.InstallDocuments(d)
}

func ReadFiles(policies, roles, tags, users string) (Documents, error) {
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
				return Documents{}, err
			}
			*entry.dest = b
		}
	}
	d.normalizeOptionalUpdates()
	return d, nil
}
