package requestprocessor

import (
	"reflect"
	"testing"

	"github.com/mmarti42/port/internal/model"
)

func TestNullableGroupNamesInOfflineRequests(t *testing.T) {
	p, err := New(Options{NameTransformation: true}, map[string]*string{GroupnameHandler: str(RegexHandlerClass), GroupnameRegex: str("s~^$~named~"), RegexSeparator: str("~")}, Environment{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		values string
		want   []string
	}{
		{"[null]", []string{}}, {"[null,null]", []string{}}, {`["",null]`, []string{"named"}}, {`[null,"team"]`, []string{"team"}},
	} {
		var req model.AccessRequest
		if err := req.DecodeStrict([]byte(`{"user":"u","userGroups":` + row.values + `}`)); err != nil {
			t.Fatal(err)
		}
		actual, err := p.PreProcess(req)
		if err != nil || !reflect.DeepEqual(actual.UserGroups, row.want) {
			t.Errorf("%s: got %#v, %v", row.values, actual.UserGroups, err)
		}
	}
}
