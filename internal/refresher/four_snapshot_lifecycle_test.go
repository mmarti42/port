package refresher

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/adminclient"
	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

func TestFourSnapshotLifecycle(t *testing.T) {
	checkFourSnapshots(t, "", "java.json", 8, 3)
}

func TestAdminUserStoreRetrieverLifecycle(t *testing.T) {
	checkFourSnapshots(t, "user-refresh.json", "java-user-refresh.json", 12, 7)
}

func checkFourSnapshots(t *testing.T, profile, golden string, phases, heldCount int) {
	const dir = "../../testdata/greenplum/four-snapshot-lifecycle"
	read := func(file string, v any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	type query struct{ ID, User, Resource, Permission string }
	type stage struct {
		ID, CaptureHeld string
		TagError        int
		UserStatus      int
		Restart         bool
		policystore.Versions
	}
	var suite struct {
		Service    string
		AccessTime int64
		Queries    []query
		Stages     []stage
	}
	type heldResult struct {
		EngineVersion int64
		Allowed       bool
		PolicyID      int64
		PolicyVersion *int64
	}
	var observed []struct {
		ID                              string
		Versions                        policystore.Versions
		Responses                       map[string]json.RawMessage
		Held                            *heldResult
		InitUserPoll, ScheduledUserPoll []string
	}
	read("suite.json", &suite)
	if profile != "" {
		suite.Stages = nil
		read(profile, &suite)
	}
	read(golden, &observed)
	if len(suite.Stages) != len(observed) || len(suite.Stages) != phases || len(suite.Queries) != 7 {
		t.Fatal("incomplete lifecycle input or Java observation set")
	}

	var mu sync.Mutex
	var phase stage
	var replies map[string]map[int]bool
	var userPoll []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var name, prefix, param string
		var version int64
		switch {
		case strings.Contains(r.URL.Path, "/policies/download/"):
			name, prefix, param, version = "policies", "p", "lastKnownVersion", phase.Policies
		case strings.Contains(r.URL.Path, "/roles/"):
			name, prefix, param, version = "roles", "r", "lastKnownRoleVersion", phase.Roles
		case strings.Contains(r.URL.Path, "/tags/"):
			name, prefix, param, version = "tags", "t", "lastKnownVersion", phase.Tags
		case strings.Contains(r.URL.Path, "/xusers/"):
			name, prefix, param, version = "userStore", "u", "lastKnownUserStoreVersion", phase.UserStore
		default:
			t.Errorf("unexpected Admin endpoint %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		status := http.StatusOK
		switch {
		case name == "userStore" && phase.UserStatus != 0:
			status = phase.UserStatus
		case name == "tags" && phase.TagError != 0:
			status = phase.TagError
		case phase.Restart || r.URL.Query().Get(param) == strconv.FormatInt(version, 10):
			status = http.StatusNotModified
		}
		if replies[name] == nil {
			replies[name] = make(map[int]bool)
		}
		replies[name][status] = true
		if name == "userStore" {
			if len(replies["policies"]) == 0 {
				t.Errorf("%s: user store was polled before resolving the policy response", phase.ID)
			}
			userPoll = append(userPoll, fmt.Sprintf("%s/%d", r.URL.Query().Get(param), status))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%s%d.json", prefix, version)))
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = w.Write(data)
		} else if status != http.StatusNotModified {
			fmt.Fprint(w, `{"status":"unavailable"}`)
		}
	}))
	defer server.Close()

	client, err := adminclient.New(adminclient.Config{BaseURL: server.URL, ServiceName: suite.Service, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	opts := policystore.Options{CacheFile: filepath.Join(t.TempDir(), "gp.json")}
	var store *policystore.Store
	var refresh *Refresher
	var held policystore.View
	var prepared model.AccessRequest
	var responses, versions, heldChecks int
	for i, step := range suite.Stages {
		want := observed[i]
		if want.ID != step.ID || len(want.Responses) != len(suite.Queries) {
			t.Fatalf("invalid golden for %s", step.ID)
		}
		mu.Lock()
		phase, replies, userPoll = step, make(map[string]map[int]bool), nil
		mu.Unlock()
		if store == nil || step.Restart {
			store, err = policystore.NewWithOptions(suite.Service, opts)
			if err != nil {
				t.Fatal(err)
			}
			if step.Restart {
				if err := store.RestoreCache(); err != nil {
					t.Fatal(err)
				}
			}
			refresh = New(client, store)
		}
		err := refresh.Refresh(t.Context())
		wantError := step.TagError
		if step.UserStatus >= 400 {
			wantError = step.UserStatus
		}
		if wantError != 0 {
			var failure *adminclient.HTTPError
			if !errors.As(err, &failure) || failure.StatusCode != wantError {
				t.Errorf("%s: expected Admin diagnostic %d, got %v", step.ID, wantError, err)
			}
		} else if err != nil {
			t.Fatalf("%s: refresh: %v", step.ID, err)
		}
		view := store.View()
		mu.Lock()
		t.Logf("%s: Admin replies %v, native versions %+v", step.ID, replies, view.Versions())
		if profile != "" {
			// A Go refresh makes the new receiver's initial GET, or one
			// scheduled GET on a receiver that survived the policy poll.
			expected := want.InitUserPoll
			if len(expected) == 0 {
				expected = want.ScheduledUserPoll
			}
			if !reflect.DeepEqual(userPoll, expected) {
				t.Errorf("%s: UserStore GET %v, Java %v", step.ID, userPoll, expected)
			}
		}
		if len(replies) != 4 {
			t.Errorf("%s: missing Admin download: %v", step.ID, replies)
		}
		if step.Restart || step.ID == "S02-not-modified" {
			for name, codes := range replies {
				if len(codes) != 1 || !codes[http.StatusNotModified] {
					t.Errorf("%s: %s expected only 304, got %v", step.ID, name, codes)
				}
			}
		}
		if step.TagError != 0 && !replies["tags"][step.TagError] {
			t.Errorf("%s: expected Admin tag status %d", step.ID, step.TagError)
		}
		mu.Unlock()
		if view.Versions() != want.Versions {
			t.Errorf("%s: versions %+v, Java %+v", step.ID, view.Versions(), want.Versions)
		}
		versions++
		// Policy 5001 is the fixture's script policy. Read the scope from the
		// independently recorded snapshot versions in the Java observation.
		var policyDoc struct{ Policies []model.Policy }
		var roleDoc model.RangerRoles
		read(fmt.Sprintf("p%d.json", want.Versions.Policies), &policyDoc)
		read(fmt.Sprintf("r%d.json", want.Versions.Roles), &roleDoc)
		var scriptPolicy model.Policy
		for _, p := range policyDoc.Policies {
			if p.ID == 5001 {
				scriptPolicy = p
				break
			}
		}
		var reviewers []string
		for _, role := range roleDoc.RangerRoles {
			if role.Name == "role-1" {
				for _, member := range role.Users {
					reviewers = append(reviewers, member.Name)
				}
			}
		}
		for _, q := range suite.Queries {
			req := authz.Request{RequestID: q.ID, User: &authz.User{Name: q.User, Groups: []string{}},
				Access:  &authz.Access{Resource: &authz.Resource{Name: q.Resource}, Permissions: []string{q.Permission}},
				Context: &authz.Context{ServiceName: suite.Service, AccessTime: suite.AccessTime}}
			got, err := authz.Authorize(view, suite.Service, req)
			if err != nil {
				t.Errorf("%s/%s: authorize: %v", step.ID, q.ID, err)
				continue
			}
			actual, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var a, b any
			expected := want.Responses[q.ID]
			if err := json.Unmarshal(expected, &a); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(actual, &b); err != nil {
				t.Fatal(err)
			}
			table := strings.TrimPrefix(q.Resource, "table:warehouse/checks/")
			if slices.Contains(reviewers, q.User) && slices.Contains(scriptPolicy.Resources["table"].Values, table) && q.Permission == "select" {
				access := got.Permissions[q.Permission].Access
				if got.Decision != "DENY" || got.Reason != "JavaScript execution is disabled" || access.Policy.ID != 5001 || !reflect.DeepEqual(access.Policy.Version, scriptPolicy.Version) {
					t.Errorf("%s/%s: expected script policy denial, got %s", step.ID, q.ID, actual)
				}
			} else if !reflect.DeepEqual(a, b) {
				t.Errorf("%s/%s: native %s, Java %s", step.ID, q.ID, actual, expected)
			}
			responses++
			if step.CaptureHeld == q.ID {
				held = view
				resource, err := held.Resource(q.Resource)
				if err != nil {
					t.Fatal(err)
				}
				prepared = model.AccessRequest{Resource: resource, User: q.User, AccessType: q.Permission,
					AccessTime: &model.AccessTime{Time: time.UnixMilli(suite.AccessTime)}}
			}
		}
		if want.Held != nil {
			actual, err := held.Evaluate(prepared)
			if err != nil {
				t.Fatal(err)
			}
			got := heldResult{held.Versions().Policies, actual.IsAllowed, actual.PolicyID, actual.PolicyVersion}
			if !reflect.DeepEqual(got, *want.Held) {
				t.Errorf("%s: held %+v, Java %+v", step.ID, got, *want.Held)
			}
			heldChecks++
		}
	}
	if responses != phases*len(suite.Queries) || versions != phases || heldChecks != heldCount {
		t.Fatalf("incomplete lifecycle checks: embedded %d, version sets %d, held %d", responses, versions, heldChecks)
	}
	t.Logf("%d embedded responses, %d four-version sets, %d native held results", responses, versions, heldChecks)
}
