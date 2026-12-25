package pii

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestSettleWholePasses: e-mail addresses run together, each of which the
// windows of reach miss, once cost a whole pass each. The number of whole
// passes must not grow with the text.
func TestSettleWholePasses(t *testing.T) {
	unit := "1.a@" + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." +
		strings.Repeat("d", 60) + "." + strings.Repeat("e", 50) + ".com"
	s := New()
	for _, n := range []int{64, 512} {
		text := strings.Repeat(unit, n)
		ms, passes := settleCounting(text, s.others(text), s.others)
		if passes > 3 {
			t.Errorf("%d units: %d whole passes, want at most 3", n, passes)
		}
		// The bound was not reached: the addresses are found one by one.
		if len(ms) != n {
			t.Errorf("%d units: %d matches, want %d", n, len(ms), n)
		}
		masked := Mask(text, s.Find(text), Placeholder)
		if left := s.Find(masked); len(left) != 0 {
			t.Errorf("%d units: %d values left", n, len(left))
		}
	}
}

// TestSettleGivesUp: a text which gives up one more value at every whole pass
// is masked entirely after maxWhole of them.
func TestSettleGivesUp(t *testing.T) {
	// One "y" every 2000 bytes, further apart than any window reaches, and a
	// pass which finds the first one left in a whole text only.
	text := strings.Repeat("y"+strings.Repeat("é", 1000), 8)
	pass := func(s string) []Match {
		if i := strings.IndexByte(s, 'y'); len(s) > len(text)/2 && i >= 0 {
			return []Match{{Kind: Phone, Start: i, End: i + 1}}
		}
		return nil
	}
	ms, passes := settleCounting(text, []Match{{Kind: Email, Start: 1, End: 3}}, pass)
	if passes != maxWhole+1 {
		t.Errorf("%d whole passes, want %d", passes, maxWhole+1)
	}
	end := 0
	for _, m := range ms {
		if m.Kind != Phone || m.Start != end || m.End <= m.Start || m.End-m.Start > MaxLen ||
			!utf8.ValidString(text[m.Start:m.End]) {
			t.Fatalf("%+v after %d: not a cover of the text", m, end)
		}
		end = m.End
	}
	if end != len(text) {
		t.Errorf("covered %d of %d bytes", end, len(text))
	}
}

// TestSettleStops: a whole pass which finds nothing ends the settling, with the
// matches it was given.
func TestSettleStops(t *testing.T) {
	found := []Match{{Kind: Phone, Start: 0, End: 4}}
	ms, passes := settleCounting("some text", found, func(string) []Match { return nil })
	if passes != 1 || !slices.Equal(ms, found) {
		t.Errorf("%v after %d whole passes, want %v after 1", ms, passes, found)
	}
}

// TestEverythingInvalidUTF8: bytes which start no rune do not stall the cover.
func TestEverythingInvalidUTF8(t *testing.T) {
	text := strings.Repeat("\x80", 2*MaxLen)
	got := everything(text, Card)
	want := []Match{{Kind: Card, Start: 0, End: 251}, {Kind: Card, Start: 251, End: 502},
		{Kind: Card, Start: 502, End: 2 * MaxLen}}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
