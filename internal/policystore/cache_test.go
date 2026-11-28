package policystore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDurableGeneration(t *testing.T) {
	const service = "gp"
	path := filepath.Join(t.TempDir(), "gp.cache")
	fresh := func() *Store {
		s, err := NewWithOptions(service, Options{CacheFile: path})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RestoreCache(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := fresh()
	d := Documents{
		Policies:  []byte(`{"serviceName":"gp","policyVersion":1,"serviceDef":{"name":"greenplum","resources":[{"name":"database"}],"accessTypes":[{"name":"select"}],"contextEnrichers":[{"itemId":1,"name":"users","enricher":"org.apache.ranger.plugin.contextenricher.RangerUserStoreEnricher"}]},"policies":[]}`),
		Roles:     []byte(`{"serviceName":"gp","roleVersion":2,"rangerRoles":[]}`),
		Tags:      []byte(`{"serviceName":"gp","tagVersion":3}`),
		UserStore: []byte(`{"userStoreVersion":4}`),
	}
	if err := s.InstallDocuments(d); err != nil {
		t.Fatal(err)
	}
	d.Policies[0] = '!'
	if err := s.InstallDocuments(Documents{Roles: []byte(`{"serviceName":"gp","roleVersion":5}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.InstallDocuments(Documents{Tags: []byte(`{"serviceName":"other","tagVersion":6}`)}); err == nil {
		t.Fatal("invalid service accepted")
	}
	restored := fresh()
	v := restored.Versions()
	if v.Policies != 1 || v.Roles != 5 || v.Tags != 3 || v.UserStore != 4 {
		t.Fatal(v)
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("unexpected cache permissions", stat, err)
	}
	if err := restored.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if fresh().Ready() {
		t.Fatal("deleted service was resurrected from cache")
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	empty, _ := NewWithOptions(service, Options{CacheFile: path})
	if err := empty.RestoreCache(); err == nil || empty.Ready() {
		t.Fatal("corrupt cache loaded")
	}
}
