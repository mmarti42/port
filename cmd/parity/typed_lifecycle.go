package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
)

type typedSuite struct {
	Policies, Delta, RRN string
	Resource             map[string]string
	Users                []string
}
type typedRow struct {
	Wire   authz.Result          `json:"wire"`
	Mask   model.TransformResult `json:"mask"`
	Filter model.TransformResult `json:"filter"`
}

func (suite typedSuite) observe(view policystore.View, service, user string) (typedRow, error) {
	const millis = int64(1738368000000)
	request := authz.Request{RequestID: user, User: &authz.User{Name: user},
		Context: &authz.Context{ServiceName: service, AccessTime: millis},
		Access:  &authz.Access{Resource: &authz.Resource{Name: suite.RRN}, Permissions: []string{"select"}}}
	var row typedRow
	var err error
	row.Wire, err = authz.Authorize(view, service, request)
	if err != nil {
		return row, err
	}
	raw := model.AccessRequest{AccessType: "select", User: user, AccessTime: &model.AccessTime{Time: time.UnixMilli(millis)}, Resource: model.AccessResource{Elements: suite.Resource}}
	row.Mask, err = view.EvaluateTransform(raw, model.DataMask)
	if err != nil {
		return row, err
	}
	row.Filter, err = view.EvaluateTransform(raw, model.RowFilter)
	return row, err
}

func compareTypedLifecycle(manifest, oracle string, out io.Writer) error {
	var suite typedSuite
	if err := readJSON(manifest, &suite); err != nil {
		return err
	}
	var reference map[string]map[string]json.RawMessage
	if err := readJSON(oracle, &reference); err != nil {
		return err
	}
	if len(reference) != 4 || len(suite.Users) == 0 {
		return fmt.Errorf("incomplete typed lifecycle corpus")
	}
	dir := filepath.Dir(manifest)
	full, err := os.ReadFile(filepath.Join(dir, suite.Policies))
	if err != nil {
		return err
	}
	delta, err := os.ReadFile(filepath.Join(dir, suite.Delta))
	if err != nil {
		return err
	}
	var header struct{ ServiceName string }
	if err := json.Unmarshal(full, &header); err != nil {
		return err
	}
	cacheDir, err := os.MkdirTemp("", "ranger-typed-obligations-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(cacheDir)
	opts := policystore.Options{CacheFile: filepath.Join(cacheDir, "cache.json")}
	store, err := policystore.NewWithOptions(header.ServiceName, opts)
	if err != nil {
		return err
	}
	check := func(stage string, view policystore.View) error {
		expected := reference[stage]
		if len(expected) != len(suite.Users) {
			return fmt.Errorf("missing %s typed observations", stage)
		}
		for _, user := range suite.Users {
			row, err := suite.observe(view, header.ServiceName, user)
			if err != nil {
				return err
			}
			actual, want, err := comparisonJSON(row, expected[user])
			if err != nil {
				return err
			}
			if !bytes.Equal(actual, want) {
				return fmt.Errorf("typed %s %s:\n Java %s\n Go %s", stage, user, want, actual)
			}
		}
		return nil
	}
	restore := func(stage string) error {
		fresh, err := policystore.NewWithOptions(header.ServiceName, opts)
		if err != nil {
			return err
		}
		if err := fresh.RestoreCache(); err != nil {
			return err
		}
		return check(stage, fresh.View())
	}
	if err := store.InstallUpdate(store.View(), policystore.Documents{Policies: full}); err != nil {
		return err
	}
	held := store.View()
	if err := check("initial", held); err != nil {
		return err
	}
	if err := restore("fullCache"); err != nil {
		return err
	}
	if err := store.InstallUpdate(held, policystore.Documents{Policies: delta}); err != nil {
		return err
	}
	if err := check("delta", store.View()); err != nil {
		return err
	}
	if err := check("initial", held); err != nil {
		return fmt.Errorf("held generation: %w", err)
	}
	if err := restore("deltaCache"); err != nil {
		return err
	}
	fmt.Fprintf(out, "Typed policies: %d Java/Go public responses with both underlying obligations, %d held-view rechecks\n", 4*len(suite.Users), len(suite.Users))
	return nil
}
