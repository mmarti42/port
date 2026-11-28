package policyevaluator

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/mmarti42/port/internal/model"
)

func TestApacheValidityCondition(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/apache/validityscheduler/condition-evaluator.json")
	if err != nil {
		t.Fatal(err)
	}
	var methods []struct {
		Method    string
		Schedules []json.RawMessage
		Cases     []struct {
			At    time.Time
			Match bool
		}
	}
	if err := json.Unmarshal(raw, &methods); err != nil {
		t.Fatal(err)
	}
	for _, method := range methods {
		t.Run(method.Method, func(t *testing.T) {
			var values []string
			for _, schedule := range method.Schedules {
				values = append(values, string(schedule))
			}
			def := model.ConditionDef{Evaluator: conditionPackage + "RangerValidityScheduleConditionEvaluator"}
			evaluate, err := compileStandardCondition(def, values)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range method.Cases {
				// The Apache fixture constructs each observation with Calendar.getInstance().
				at := row.At
				local := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), 0, time.Local)
				got, err := evaluate(model.AccessRequest{AccessTime: &model.AccessTime{Time: local}})
				if err != nil || got != row.Match {
					t.Errorf("%v: Java %t, Go %t (%v)", local, row.Match, got, err)
				}
			}
		})
	}
}
