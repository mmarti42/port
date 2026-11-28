package validityschedule

import (
	"testing"
	"time"
)

func TestJavaScheduleDateFields(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ input, utc string }{
		{"002027/2/003 4:05:6", "2027-02-03T09:05:06Z"},
		{" ２０２７/ ０２/\t０３  ٠٤:٠٥:٠٦.900", "2027-02-03T09:05:06Z"},
		{"2027/2/3 4:5:-0", "2027-02-03T09:05:00Z"},
		{"2027/2/3 4:5:6𝟞", "2027-02-03T09:05:06Z"},
		{"2027/11/7 1:30:0", "2027-11-07T06:30:00Z"},
		{"2028/2/29 0:0:0", "2028-02-29T05:00:00Z"},
		{"2027/3/14 2:30:0", ""}, // spring gap
		{"2027/2/29 0:0:0", ""},
		{"2027/2/3 4:5:", ""},
		{"2027/2/3 4:5:𝟞", ""}, // surrogate pair in a mandatory numeric field
		{"2027/2/3 4:5:+0", ""},
		{"2027/2/3 4:5:-6", ""},
		{"2027/2/3 4:5:\u00a06", ""},
		{"2027/2/3\t4:5:6", ""},
		{"2027/2/3 24:0:0", ""},
		{"2027/0/3 4:5:6", ""},
		{"0000/2/3 4:5:6", ""},
	}
	for _, tc := range tests {
		got, ok := parseDate(tc.input, zone)
		if wantOK := tc.utc != ""; ok != wantOK || ok && got.UTC().Format(time.RFC3339) != tc.utc {
			t.Errorf("parseDate(%q) = %v, %t; want %q", tc.input, got, ok, tc.utc)
		}
	}
}
