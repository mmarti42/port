package regexp2

import "testing"

func TestPreviousMatchEndAfterEmptyMatch(t *testing.T) {
	for _, java := range []bool{false, true} {
		re := MustCompile(`\G`, None)
		re.JavaPreviousMatchEnd = java
		first, err := re.FindStringMatch("ab")
		if err != nil || first == nil || first.Index != 0 || first.Length != 0 {
			t.Fatal("first", first, err)
		}
		next, err := re.FindNextMatch(first)
		if err != nil || (next == nil) != java || next != nil && next.Index != 1 {
			t.Errorf("JavaPreviousMatchEnd=%v: next match %v, error %v", java, next, err)
		}
	}
}
