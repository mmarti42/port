package policyevaluator

import "github.com/mmarti42/port/internal/model"

// Collections.sort throws on a group list mixing null and String. A policy
// can catch and read the JVM's message. Locate the first comparison with null
// in the natural run or insertion step used by JDK 17's ComparableTimSort.
func nullGroupSortMessage(names []string, nullAt int) string {
	const prefix = "java.lang.NullPointerException: "
	const argument = prefix + `Cannot read field "value" because "anotherString" is null`
	const scan = prefix + `Cannot invoke "java.lang.Comparable.compareTo(Object)" because "a[runHi]" is null`
	const pivot = prefix + `Cannot invoke "java.lang.Comparable.compareTo(Object)" because "pivot" is null`
	const key = prefix + `Cannot invoke "java.lang.Comparable.compareTo(Object)" because "key" is null`

	size := len(names) + 1
	minRun, remainder := size, 0
	for minRun >= 32 {
		remainder |= minRun & 1
		minRun >>= 1
	}
	minRun += remainder
	for start := 0; start < size; {
		if start == nullAt {
			if start+1 == size {
				return key
			}
			return argument
		}
		if start+1 == nullAt {
			return scan
		}
		// No input after the null member has been consumed so far. These
		// indices therefore also address the slice of non-null names.
		descending := model.CompareJavaStrings(names[start+1], names[start]) < 0
		end := start + 2
		for end < size {
			if end == nullAt {
				return scan
			}
			less := model.CompareJavaStrings(names[end], names[end-1]) < 0
			if less != descending {
				break
			}
			end++
		}
		start = max(end, min(size, start+minRun))
		if nullAt < start {
			return pivot
		}
	}
	return scan
}
