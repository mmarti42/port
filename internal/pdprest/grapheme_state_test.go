package pdprest

import "testing"

func TestGreenplumGraphemeBoundaryStateHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_state"
	for _, profile := range []string{"literal", "counted"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 42, false)
		})
	}
}

func TestGreenplumGraphemeGroupsHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_groups"
	for _, profile := range []string{"lookahead", "lookbehind", "atomic", "repeat"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 24, false)
		})
	}
}

func TestGreenplumNestedGraphemeGroupsHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_nested"
	for _, profile := range []string{"retained", "loop", "assertion", "possessive", "capture"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 28, false)
		})
	}
}

func TestGreenplumGraphemeLoopsHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_loops"
	for _, profile := range []string{"original", "memoized", "bounded", "lazy"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 36, false)
		})
	}
}

func TestGreenplumGraphemeEmptyLoopsHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_empty_loops"
	for _, profile := range []string{"greedy", "bounded", "lazy", "literal"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 48, false)
		})
	}
}

func TestGreenplumDeterministicEmptyGroupHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_deterministic_empty"
	for _, profile := range []string{"twice", "skipped"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 16, false)
		})
	}
}

func TestGreenplumGraphemeLoopCapturesHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_loop_captures"
	for _, profile := range []string{"outer", "retained", "active", "ordinary"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 16, false)
		})
	}
}

func TestGreenplumGraphemeSpecialAtomsHTTP(t *testing.T) {
	const root = "../../testdata/greenplum/requestprocessor/grapheme_special_atoms"
	for _, profile := range []string{"line", "atomic", "alternation"} {
		t.Run(profile, func(t *testing.T) {
			compareEmbeddedHTTP(t, root, profile+"-http.json", 16, false)
		})
	}
}
