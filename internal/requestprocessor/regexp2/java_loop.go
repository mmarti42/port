package regexp2

type loopStep struct {
	id, body, initialIterations int
	init                        bool
}

type loopSearch struct {
	priorIterations int
	failed          map[int]struct{}
}

// SetJavaLoop registers the empty markers at Loop.matchInit and at each body
// entry. Required iterations and the first body attempt skip the failed set.
func (re *Regexp) SetJavaLoop(init, body string, initialIterations int) {
	start, entry := re.internalGroupNumber(init), re.internalGroupNumber(body)
	if start < 0 || entry < 0 {
		return
	}
	if re.javaLoopSteps == nil {
		re.javaLoopSteps = make(map[int]loopStep)
	}
	step := loopStep{id: len(re.javaLoopSteps) / 2, body: entry, initialIterations: initialIterations}
	re.javaLoopSteps[entry] = step
	step.init = true
	re.javaLoopSteps[start] = step
}
