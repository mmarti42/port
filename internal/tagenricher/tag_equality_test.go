package tagenricher

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestRangerTagForEvalEquality(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/greenplum/audit/tag-events/equality.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID          string
		Left, Right model.Tag
		Equal       bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			for _, dedup := range []bool{true, false} {
				left, err := compileTag(tc.Left, dedup)
				if err != nil {
					t.Fatal(err)
				}
				right, err := compileTag(tc.Right, dedup)
				if err != nil {
					t.Fatal(err)
				}
				if got := left.identity == right.identity; got != tc.Equal {
					t.Errorf("dedup=%v: equal=%v, Ranger=%v", dedup, got, tc.Equal)
				}
			}
		})
	}
}
