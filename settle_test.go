package pii

import (
	"slices"
	"strings"
	"testing"
)

// TestSettle: hiding one value lets another be read beside it (issue #14).
func TestSettle(t *testing.T) {
	gap := strings.Repeat(" x", 800)
	for _, c := range []struct{ text, want string }{
		{"::0:0100000000", "[IPV6]:[PHONE]"},
		{"10.0.0.0.411191111 1111 0000", "[IPV4].[CARD] 0000"},
		{"0100000000.4111111111111111", "[PHONE].[CARD]"},
		{"0100000000.41111111 11111111", "[PHONE].[CARD]"},
		// One value uncovers the next, which uncovers the next.
		{"+10000010+10000010+10000010", "[PHONE][PHONE][PHONE]"},
		{"+10000010::1+10000010::1", "[PHONE][IPV6][PHONE][IPV6]"},
		// Two chains far apart, searched in two windows.
		{"+10000010+10000010+10000010" + gap + " +10000010+10000010+10000010",
			"[PHONE][PHONE][PHONE]" + gap + " [PHONE][PHONE][PHONE]"},
		// An SSN between them, and what it lets be read.
		{"+10000010+10000010 123-45-6789", "[PHONE][PHONE] [SSN]"},
		// The SSN lets the number after it be read, though an earlier search
		// had found another number further on.
		{"100100001+10010000\xf5::1+10000\x7f0010::+10010000",
			"[SSN][PHONE]\xf5[IPV6]+10000\x7f[IPV6][PHONE]"},
		// What the masked text reveals ("::1:123" reads as an address) does
		// not give back a digit the first search masks.
		{"+10000010::1:123-45-6789", "[PHONE][IPV6][SSN]"},
		{"+33 6 12 34 56 78::1:212-555-1234", "[PHONE][IPV6][NANP]"},
	} {
		s := New()
		masked := Mask(c.text, s.Find(c.text), Placeholder)
		if masked != c.want {
			t.Errorf("%q: masked %q, want %q", c.text, masked, c.want)
		}
	}
}

// Two texts where searching around what was masked is not enough: a card read
// far from it in a run of digits, and a window cut that reads a card which
// hides an e-mail address. What Find masks must leave it nothing to find.
func TestSettleWholeText(t *testing.T) {
	card := []byte("4000000000000000000")
	for !ValidCard(string(card)) {
		card[18]++
	}
	spaced := strings.Join(strings.Split(string(card[:16]), ""), " ")
	head := string(card[16]) + "-" + string(card[17]) + "-" + string(card[18]) + ".a@"
	domain := strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "."
	texts := []string{"10.0.0.4 1 4 5 8 4 6 5 5 9 2 6 2 4" + strings.Repeat(" 1", 15)}
	for total := 240; total <= MaxLen; total++ {
		mail := head + domain + strings.Repeat("e", total-len(head)-len(domain)-4) + ".com"
		texts = append(texts, "x9"+spaced+" "+mail+".4111111111111111.com")
	}
	s := New()
	for _, text := range texts {
		masked := Mask(text, s.Find(text), Placeholder)
		if left := s.Find(masked); len(left) != 0 {
			t.Errorf("Find(%q) leaves %v in %q", text, left, masked)
		}
	}
}

// TestSettleNothingFound: with nothing found nothing is masked, so there is no
// second search and nothing is built.
func TestSettleNothingFound(t *testing.T) {
	searches := 0
	pass := func(string) []Match { searches++; return nil }
	if got := settle("some text", nil, pass); got != nil || searches != 0 {
		t.Errorf("settle: %v after %d searches, want none", got, searches)
	}
	found := []Match{{Kind: Phone, Start: 0, End: 4}}
	if got := settleMore("some text", found, found, pass); len(got) != 1 || searches != 0 {
		t.Errorf("settleMore: %v after %d searches with nothing added, want none", got, searches)
	}
	text := strings.Repeat("x", 1<<10)
	allocs := testing.AllocsPerRun(10, func() {
		if got := grow(text, found, nil, reach, pass); len(got) != 1 || &got[0] != &found[0] {
			t.Errorf("grow: %v, want the matches it was given", got)
		}
	})
	if allocs != 0 || searches != 0 {
		t.Errorf("grow: %v allocations and %d searches, want none", allocs, searches)
	}
}

// TestSettleLongChain: a chain gives up one value at a time, each of which
// must be found, in time that stays linear (see TestLongRunsStayLinear).
func TestSettleLongChain(t *testing.T) {
	const n = 3000
	ms := New().Find(strings.Repeat("+10000010", n))
	var want []Match
	for i := range n {
		want = append(want, Match{Kind: Phone, Start: 9 * i, End: 9*i + 9})
	}
	if !slices.Equal(ms, want) {
		t.Fatalf("%d matches, want %d", len(ms), n)
	}
}
