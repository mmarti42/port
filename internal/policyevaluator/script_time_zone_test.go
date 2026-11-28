package policyevaluator

import (
	"testing"
	"time"
)

func TestScriptTimeZone(t *testing.T) {
	// Offsets in minutes, observed with java.util.TimeZone on JDK 17.
	january := time.Date(2027, 1, 5, 14, 0, 0, 0, time.UTC)
	july := time.Date(2027, 7, 5, 14, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		jan  int
		jul  int
	}{
		{"ACT", 570, 570}, {"AET", 660, 600}, {"AGT", -180, -180}, {"ART", 120, 180},
		{"AST", -540, -480}, {"BET", -180, -180}, {"BST", 360, 360}, {"CAT", 120, 120},
		{"CNT", -210, -150}, {"CST", -360, -300}, {"CTT", 480, 480}, {"EAT", 180, 180},
		{"ECT", 60, 120}, {"EST", -300, -300}, {"HST", -600, -600}, {"IET", -300, -240},
		{"IST", 330, 330}, {"JST", 540, 540}, {"MIT", 780, 780}, {"MST", -420, -420},
		{"NET", 240, 240}, {"NST", 780, 720}, {"PLT", 300, 300}, {"PNT", -420, -420},
		{"PRT", -240, -240}, {"PST", -480, -420}, {"SST", 660, 660}, {"VST", 420, 420},
		{"GMT-8", -480, -480}, {"GMT+123", 83, 83}, {"GMT+00001", 1, 1}, {"GMT+:30", 30, 30},
		{"GMT+05:30", 330, 330}, {"gmt+05:30", 0, 0}, {"UTC+05:30", 0, 0},
		{"GMT+24:00", 0, 0}, {"GMT+12:60", 0, 0}, {"GMT+1:2", 0, 0}, {"Local", 0, 0},
	} {
		loc := scriptTimeZone(tc.name)
		_, jan := january.In(loc).Zone()
		_, jul := july.In(loc).Zone()
		if jan != tc.jan*60 || jul != tc.jul*60 {
			t.Errorf("%s: January/July offsets are %d/%d minutes; want %d/%d", tc.name, jan/60, jul/60, tc.jan, tc.jul)
		}
	}
}
