package policystore

import (
	"errors"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestMembershipRefreshPreservesInitializedPermissionFilter(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/embedded/access_spelling.json")
	if err != nil {
		t.Fatal(err)
	}
	store, _ := New("gpdb_dev")
	beforeDownload := store.View()
	if err := store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.InstallLocalIfCurrent(beforeDownload, Documents{Policies: data}); !errors.Is(err, ErrGenerationChanged) {
		t.Fatalf("local sources downloaded for a stale generation: %v", err)
	}
	req := model.AccessRequest{User: "alice", AccessType: "READ", Resource: model.AccessResource{Elements: map[string]string{"database": "partial"}}}
	expectDecision(t, store, req, true)
	expectDecision(t, store, req, false)
	for _, membership := range []Documents{
		{Roles: []byte(`{"serviceName":"gpdb_dev","roleVersion":1}`)},
		{UserStore: []byte(`{"userStoreVersion":2,"userAttrMapping":{"alice":{"team":"analytics"}}}`)},
		{Tags: []byte(`{"serviceName":"gpdb_dev","tagVersion":3}`)},
	} {
		if err := store.InstallUpdate(store.View(), membership); err != nil {
			t.Fatal(err)
		}
		expectDecision(t, store, req, false)
	}
	if err := store.Install(data, nil); err != nil {
		t.Fatal(err)
	}
	expectDecision(t, store, req, true)
}
