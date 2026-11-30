package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestRoleOptionNumberLimits(t *testing.T) {
	data, err := os.ReadFile("../../testdata/greenplum/userstore/role-option-numbers.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Lengths []int
		Forms   []struct {
			Name, Prefix, Digit, Suffix string
			Expected                    [][2]string
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Lengths)*len(fixture.Forms) != 132 {
		t.Fatal("incomplete Java fixture")
	}
	for _, form := range fixture.Forms {
		for i, size := range fixture.Lengths {
			n := form.Prefix + strings.Repeat(form.Digit, size-len(form.Prefix)-len(form.Suffix)) + form.Suffix
			raw := []byte(`{"rangerRoles":[{"name":"staff","options":{"nested":[{"v":` + n + `}]},"users":[{"name":"alice"}]}]}`)
			for j, reader := range []RoleReader{EmbeddedRoleReader, AdminRoleReader} {
				doc, err := ParseRetrievedRoles(raw, reader)
				want := form.Expected[i][j]
				if want == "JsonMappingException" {
					if doc != nil || !errors.Is(err, ErrRoleOptionNumber) {
						t.Errorf("%s/%d/%d: want a rejected delivery, got %v", form.Name, size, reader, err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				v, err := parseJavaValue(doc.RangerRoles[0].Options["nested"], reader == EmbeddedRoleReader)
				if err != nil {
					t.Fatal(err)
				}
				val := v.([]any)[0].(javaObjectValue).fields["v"]
				var class string
				switch val.(type) {
				case javaDouble:
					class = "Double"
				case json.Number:
					class = "BigInteger"
				case string:
					class = "String"
				}
				h, ok := roleOptionHash(val)
				if got := fmt.Sprintf("%s:%d", class, int32(h)); !ok || got != want {
					t.Errorf("%s/%d/%d: got %s, want %s", form.Name, size, reader, got, want)
				}
			}
		}
	}
}

func TestRoleNumberBoundariesPreserveSource(t *testing.T) {
	long := strings.Repeat("9", 1024)
	oversized := strings.Repeat("9", 1001)
	for _, option := range []string{`"options":{"n":` + oversized + `,"n":1}`, `"options":{"n":` + oversized + `},"options":{}`} {
		raw := []byte(`{"rangerRoles":[{"name":"staff",` + option + `}]}`)
		if _, err := ParseAdminRoles(raw); !errors.Is(err, ErrRoleOptionNumber) {
			t.Fatal("overwritten value was accepted", err)
		}
		if _, err := ParseRangerRoles(raw); err != nil {
			t.Fatal("source-neutral DTO", err)
		}
	}
	if _, err := ParseAdminRoles([]byte(`{"rangerRoles":[{"options":{"` + long + `":"` + long + `"}}]}`)); err != nil {
		t.Fatal("quoted number", err)
	}
	raw := []byte(`{"rangerRoles":[{"description":"` + strings.Repeat("a", 33000) + `","options":{"n":1.` + strings.Repeat("2", 1000) + `}}]}`)
	if _, err := ParseAdminRoles(raw); !errors.Is(err, ErrRoleOptionNumber) || !strings.Contains(err.Error(), "streaming parser boundary") {
		t.Fatal("ambiguous streaming boundary", err)
	}
}
