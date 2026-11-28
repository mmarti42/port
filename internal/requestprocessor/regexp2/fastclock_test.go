package regexp2

import (
	"testing"
	"time"
)

func TestDeadlineStartsAfterIdle(t *testing.T) {
	const timeout = time.Second
	makeDeadline(timeout)
	stopClock()
	lastTick := fast.current.read()
	defer stopClock()

	// No updater runs during this interval. A new search must still receive
	// its entire timeout, including when the first tick follows immediately.
	idle := 2 * clockPeriod
	time.Sleep(idle)
	deadline := makeDeadline(timeout)
	if remaining := deadline - lastTick; remaining < durationToTicks(idle+timeout) {
		t.Fatalf("new deadline after idle: %d ticks from the last tick, want at least %d", remaining, durationToTicks(idle+timeout))
	}
}
