package pii

import (
	"strings"
	"testing"
	"time"
)

// TestLongRunsStayLinear: long runs of the bytes each pattern is made of.
// v0.1.0 tried every end of an unbounded card candidate: 1 MiB of "1 " took
// 11 min 56 s (measured 2026-10-26 under load). The test compares growth,
// not durations, so that it holds on a slow or loaded runner and under the
// race detector: from 128 KiB to 2 MiB, linear is ×16, quadratic ×256; the
// threshold, ×64, sits far from both (at load 80, linear measured ×9–×13
// for ×4 of size).
func TestLongRunsStayLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("MiB inputs")
	}
	s := New()
	timeOf := func(unit string, n int) time.Duration {
		text := strings.Repeat(unit, n/len(unit))
		best := time.Duration(1<<63 - 1)
		for i := 0; i < 2; i++ {
			t0 := time.Now()
			s.Find(text)
			best = min(best, time.Since(t0))
		}
		return best
	}
	for _, unit := range []string{"0", "1 ", "+1", "a", "a@", "1.", ":", "::1", "FR", "4111 ", "0-", "+33 6 ", "123-45-", "212 555-", "(212) ", "+1 212 555 1234 646 ", "123-45-6789 212-555-1234 ", "0100000000.4111111111111111 "} {
		grows(t, unit, 128<<10, timeOf)
	}
	// A chain that gives up one value at a time costs a window searched again
	// for each, some tens of times the bytes: linear all the same, and judged
	// on smaller texts, with the same growth of ×16.
	for _, unit := range []string{"+10000010", "+10000010::1"} {
		grows(t, unit, 8<<10, timeOf)
	}
}

// grows fails when 16 times size bytes of unit cost far more than 16 times
// what size bytes do.
func grows(t *testing.T, unit string, size int, timeOf func(string, int) time.Duration) {
	t.Helper()
	small, big := timeOf(unit, size), timeOf(unit, 16*size)
	t.Logf("%q: %d KiB %v, %d KiB %v", unit, size>>10, small, 16*size>>10, big)
	if big > 64*small+100*time.Millisecond {
		t.Errorf("%q: %d KiB in %v but %d KiB in %v: not linear", unit, size>>10, small, 16*size>>10, big)
	}
}
