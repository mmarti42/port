package validityschedule

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestApacheValidityScheduler uses TestPolicyEngine.runValiditySchedulerTests'
// three original fixture files, fixed local calendar, and all three assertions.
func TestApacheValidityScheduler(t *testing.T) {
	pacific, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []struct {
		name  string
		count int
	}{{"invalid", 22}, {"valid", 6}, {"valid-and-applicable", 19}} {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "apache", "validityscheduler", "test-validity-schedules-"+suite.name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var cases []struct {
			Name, AccessTime  string
			ValiditySchedules []json.RawMessage
			Result            struct {
				IsValid, IsApplicable  bool
				ValidationFailureCount int
			}
		}
		if err := json.Unmarshal(data, &cases); err != nil {
			t.Fatal(err)
		}
		if len(cases) != suite.count {
			t.Fatalf("%s: got %d cases", suite.name, len(cases))
		}
		for _, test := range cases {
			t.Run(suite.name+"/"+test.Name, func(t *testing.T) {
				at, err := time.Parse("20060102-15:04:05.000-0700", test.AccessTime)
				if err != nil {
					t.Fatal(err)
				}
				var fails []error
				applicable := false
				for _, s := range test.ValiditySchedules {
					e, f := Compile(s, pacific, at)
					fails = append(fails, f...)
					if len(f) == 0 {
						applicable = applicable || e.Applicable(at)
					}
				}
				valid := len(fails) == 0
				applicable = applicable && valid
				if valid != test.Result.IsValid || applicable != test.Result.IsApplicable || len(fails) != test.Result.ValidationFailureCount {
					t.Fatalf("got valid=%t applicable=%t failures=%v; expected %+v", valid, applicable, fails, test.Result)
				}
			})
		}
	}
}
