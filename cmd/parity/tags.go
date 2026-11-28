package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/mmarti42/port/internal/model"
	"github.com/mmarti42/port/internal/tagenricher"
)

// compareTagMatches covers intermediate tag assignment, including cases in
// which different matches would produce the same final access decision.
func compareTagMatches(path, observations string, out io.Writer) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fixture struct {
		ServiceDef model.ServiceDef
		Tests      []struct {
			Name       string
			Resource   model.AccessResource
			AccessType string
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		return err
	}
	tags, err := model.ParseServiceTags(data)
	if err != nil {
		return err
	}
	enricher, err := tagenricher.New(fixture.ServiceDef, tags)
	if err != nil {
		return err
	}
	var rows []struct {
		Name string
		Tags []model.TagForEval
	}
	if err := readJSON(observations, &rows); err != nil {
		return err
	}
	want := make(map[string][]model.TagForEval, len(rows))
	for _, row := range rows {
		if _, ok := want[row.Name]; ok || row.Name == "" || row.Tags == nil {
			return fmt.Errorf("invalid Java tag observation %q", row.Name)
		}
		want[row.Name] = row.Tags
	}
	if len(fixture.Tests) == 0 {
		return fmt.Errorf("no tag scenarios in %s", path)
	}
	for _, test := range fixture.Tests {
		ref, ok := want[test.Name]
		if !ok {
			return fmt.Errorf("missing Java tag observation for %s", test.Name)
		}
		delete(want, test.Name)
		got, err := enricher.Enrich(model.AccessRequest{Resource: test.Resource, AccessType: test.AccessType, User: "testUser"})
		if err != nil {
			return fmt.Errorf("%s: %w", test.Name, err)
		}
		actual, expected := sortedTags(got), sortedTags(ref)
		if !slices.EqualFunc(actual, expected, bytes.Equal) {
			return fmt.Errorf("tag assignment %s: Java %s, Go %s", test.Name, expected, actual)
		}
	}
	if len(want) != 0 {
		return fmt.Errorf("unconsumed Java tag observations: %d", len(want))
	}
	fmt.Fprintf(out, "%s: %d/%d Java and Go tag assignments match (type, attributes, match type)\n", filepath.Base(path), len(fixture.Tests), len(fixture.Tests))
	return nil
}

// JSON orders map keys, and the Java result is a Set with unspecified order.
func sortedTags(tags []model.TagForEval) [][]byte {
	values := make([][]byte, 0, len(tags))
	for _, tag := range tags {
		b, _ := json.Marshal(tag) // TagForEval contains only strings and string maps.
		values = append(values, b)
	}
	slices.SortFunc(values, bytes.Compare)
	return values
}
