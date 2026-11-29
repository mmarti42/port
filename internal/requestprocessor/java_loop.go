package requestprocessor

import (
	"math"
	"strconv"
	"strings"
)

type javaLoop struct {
	init, body        string
	initialIterations int
}

func loopMarker(name string) string { return "(?<" + name + `>)\k<` + name + ">" }

// Pattern gives a failed-position set to greedy Loop nodes with cmax == MAX_VALUE.
// Ques, finite Curly and LazyLoop have no such set.
func memoizedLoopMinimum(q string) (int, bool) {
	switch q {
	case "*":
		return 0, true
	case "+":
		return 1, true
	}
	if !strings.HasPrefix(q, "{") || !strings.HasSuffix(q, "}") {
		return 0, false
	}
	low, high, comma := strings.Cut(q[1:len(q)-1], ",")
	if !comma {
		return 0, false
	}
	if high != "" {
		maximum, err := strconv.Atoi(high)
		if err != nil || maximum != math.MaxInt32 {
			return 0, false
		}
	}
	n, err := strconv.Atoi(low)
	return n, err == nil
}
