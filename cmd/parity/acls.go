package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mmarti42/port/internal/authz"
	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/policystore"
	"github.com/mmarti42/port/internal/resourceacl"
	"github.com/mmarti42/port/internal/tagenricher"
)

type aclSuite struct {
	Snapshot, Tags, ApacheExpected, GreenplumSnapshot string
	Resources                                         []string
	Cases                                             []authz.ResourcePermissionsRequest
	AccessTime                                        int64
	DisabledJavaScript                                map[string]struct{ ACLs, Permissions json.RawMessage }
}
type aclObservation struct {
	Snapshot    string
	Request     authz.ResourcePermissionsRequest
	Permissions json.RawMessage
	ACLs        json.RawMessage
}
type aclReplay func(authz.ResourcePermissionsRequest) (resourceacl.ACLs, authz.ResourcePermissions, error)

func compareACLs(manifest, observations string, out io.Writer) error {
	var suites []aclSuite
	if err := readJSON(manifest, &suites); err != nil {
		return err
	}
	var rows []aclObservation
	if err := readJSON(observations, &rows); err != nil {
		return err
	}
	root := filepath.Dir(filepath.Dir(manifest))
	index := map[[2]string]aclObservation{}
	for _, row := range rows {
		if row.Request.Resource == nil || len(row.ACLs) == 0 || len(row.Permissions) == 0 {
			return errors.New("incomplete Java ACL observation")
		}
		key := [2]string{row.Snapshot, row.Request.Resource.Name}
		if _, exists := index[key]; exists {
			return fmt.Errorf("duplicate Java ACL observation %v", key)
		}
		index[key] = row
	}
	var failures []error
	total, product := 0, 0
	for _, suite := range suites {
		lookup, err := compileACLSuite(root, filepath.Dir(observations), suite)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", suite.Snapshot, err))
			continue
		}
		names := suite.Resources
		for _, test := range suite.Cases {
			names = append(names, test.Resource.Name)
		}
		if suite.ApacheExpected != "" {
			var tests []authz.ResourcePermissionsRequest
			if err := readJSON(filepath.Join(root, suite.ApacheExpected), &tests); err != nil {
				return err
			}
			for _, test := range tests {
				names = append(names, test.Resource.Name)
			}
		}
		for _, name := range names {
			key := [2]string{suite.Snapshot, name}
			want, ok := index[key]
			if !ok {
				return fmt.Errorf("missing Java ACL observation for %v", key)
			}
			delete(index, key)
			comparison := "Java"
			if fixed, blocked := suite.DisabledJavaScript[name]; blocked {
				if len(fixed.ACLs) == 0 || len(fixed.Permissions) == 0 {
					return fmt.Errorf("incomplete disabled-JavaScript ACL expectation for %v", key)
				}
				want.ACLs, want.Permissions = fixed.ACLs, fixed.Permissions
				comparison = "Go contract"
				product++
				delete(suite.DisabledJavaScript, name)
			}
			raw, wire, err := lookup(want.Request)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", name, err))
				continue
			}
			for _, field := range []struct {
				name     string
				actual   any
				expected json.RawMessage
			}{
				{"RangerResourceACLs", raw, want.ACLs}, {"RangerResourcePermissions", wire, want.Permissions},
			} {
				actual, expected, err := comparisonJSON(field.actual, field.expected)
				if err != nil {
					return err
				}
				if !bytes.Equal(expected, actual) {
					failures = append(failures, fmt.Errorf("%s %s %s\n %s %s\n Go   %s", suite.Snapshot, name, field.name, comparison, expected, actual))
				}
			}
			total++
		}
		if len(suite.DisabledJavaScript) != 0 {
			return fmt.Errorf("%s: unmatched disabled-JavaScript ACL expectations: %v", suite.Snapshot, suite.DisabledJavaScript)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if len(index) != 0 {
		return fmt.Errorf("unexpected Java ACL observations: %d", len(index))
	}
	if total == 0 {
		return errors.New("empty ACL manifest")
	}
	fmt.Fprintf(out, "Resource ACLs and permission responses: %d Java matches and %d exact JavaScript denials (%d total)\n", total-product, product, total)
	return nil
}

func compileACLSuite(root, observations string, suite aclSuite) (aclReplay, error) {
	path := filepath.Join(root, suite.Snapshot)
	if suite.GreenplumSnapshot != "" {
		// Replay the exact component-qualified snapshot observed by Java.
		path = filepath.Join(observations, suite.GreenplumSnapshot)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		ServiceName string
		ServiceDef  model.ServiceDef
		ServiceTags json.RawMessage
		Policies    []model.Policy
		TagPolicies *struct {
			ServiceDef model.ServiceDef
			Policies   []model.Policy
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	tags := doc.ServiceTags
	if suite.Tags != "" && suite.GreenplumSnapshot == "" {
		tags, err = os.ReadFile(filepath.Join(root, suite.Tags))
		if err != nil {
			return nil, err
		}
	}
	if doc.ServiceDef.Name == "greenplum" {
		s, err := policystore.New(doc.ServiceName)
		if err != nil {
			return nil, err
		}
		roles, _ := json.Marshal(model.RangerRoles{ServiceName: doc.ServiceName})
		if err = s.InstallDocuments(policystore.Documents{Policies: data, Roles: roles, Tags: tags}); err != nil {
			return nil, err
		}
		view := s.View()
		return func(req authz.ResourcePermissionsRequest) (resourceacl.ACLs, authz.ResourcePermissions, error) {
			resource, err := view.Resource(req.Resource.Name)
			if err != nil {
				return resourceacl.ACLs{}, authz.ResourcePermissions{}, err
			}
			in := model.AccessRequest{Resource: resource, AccessTime: &model.AccessTime{Time: time.UnixMilli(req.Context.AccessTime)}}
			raw, err := view.GetResourceACLs(in)
			if err != nil {
				return raw, authz.ResourcePermissions{}, err
			}
			wire, err := authz.GetResourcePermissions(view, doc.ServiceName, req)
			return raw, wire, err
		}, nil
	}
	if doc.ServiceDef.Name != "hive" || suite.ApacheExpected == "" || doc.TagPolicies == nil {
		return nil, fmt.Errorf("unexpected ACL service type %q", doc.ServiceDef.Name)
	}
	// The four unmodified embedded fixtures only address table:database/table.
	// Hive's URL matcher is outside the Greenplum port; retain the complete
	// database/table/column branch and every policy, tag and permission.
	def := doc.ServiceDef
	def.Resources = slices.DeleteFunc(slices.Clone(def.Resources), func(r model.ResourceDef) bool { return r.Name != "table" && r.Name != "database" && r.Name != "column" })
	repo, err := resourceacl.New(def, doc.Policies, &doc.TagPolicies.ServiceDef, doc.TagPolicies.Policies)
	if err != nil {
		return nil, err
	}
	tagDoc, err := model.ParseServiceTags(tags)
	if err != nil {
		return nil, err
	}
	enricher, err := tagenricher.New(def, tagDoc)
	if err != nil {
		return nil, err
	}
	return func(request authz.ResourcePermissionsRequest) (resourceacl.ACLs, authz.ResourcePermissions, error) {
		value, ok := strings.CutPrefix(request.Resource.Name, "table:")
		db, table, ok2 := strings.Cut(value, "/")
		if !ok || !ok2 {
			return resourceacl.ACLs{}, authz.ResourcePermissions{}, fmt.Errorf("unexpected Apache resource %q", request.Resource.Name)
		}
		req := model.AccessRequest{Resource: model.AccessResource{Elements: map[string]string{"database": db, "table": table}}}
		var err error
		req.Tags, err = enricher.Enrich(req)
		if err != nil {
			return resourceacl.ACLs{}, authz.ResourcePermissions{}, err
		}
		raw, err := repo.GetResourceACLs(req, false, true)
		return raw, authz.FromResourceACLs(request.Resource, raw), err
	}, nil
}
