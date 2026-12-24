package pii

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mustCompile(t testing.TB, kinds []Kind, pats ...Pattern) *Scanner {
	t.Helper()
	s, err := Compile(kinds, pats)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCompileRefuses(t *testing.T) {
	long := strings.Repeat("a", MaxExprLen+1)
	for _, c := range []struct{ name, expr, want string }{
		{"", "a", "no name"},
		{"n", long, "at most 1024"},
		{"n", "(", "missing closing )"},
		{"n", "a{1001}", "invalid repeat count"},
		{"n", "(a{100}){100}", "invalid repeat count"},
		{"n", strings.Repeat("a{1000}", 11), "instructions, at most 10000"},
		{"n", "", "empty string"},
		{"n", "a*", "empty string"},
		{"n", "a?", "empty string"},
		{"n", "a{0,3}", "empty string"},
		{"n", `\b`, "empty string"},
		{"n", `\B`, "empty string"},
		{"n", "^", "empty string"},
		{"n", "a|", "empty string"},
		{"n", "(a*)+", "empty string"},
		{"n", "(a?){2}", "empty string"},
		{"n", `\ba*\b|x`, "empty string"},
	} {
		if _, err := Compile(nil, []Pattern{{c.name, c.expr}}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q %q: %v, want %q", c.name, c.expr, err, c.want)
		}
	}
	if _, err := Compile([]Kind{Custom}, nil); err == nil {
		t.Error("kind custom was taken as a built-in kind")
	}
	many := make([]Pattern, MaxPatterns+1)
	for i := range many {
		many[i] = Pattern{strconv.Itoa(i), "a"}
	}
	if _, err := Compile(nil, many); err == nil {
		t.Error("too many patterns accepted")
	}
	if _, err := Compile(nil, many[:MaxPatterns]); err != nil {
		t.Error(err)
	}
	for _, expr := range []string{long[1:], "a{1000}", "a+", "x{2,}", `[^\x00-\x{10FFFF}]`, ".", "(?s).", "(a)b", "a|b"} {
		if _, err := Compile(nil, []Pattern{{"n", expr}}); err != nil {
			t.Errorf("%q: %v", expr, err)
		}
	}
}

func TestCompileFinds(t *testing.T) {
	const text = "id EMP-0042, mail EMP-0042@example.org."
	emp := Pattern{"employee", `EMP-\d{4}`}
	got := Mask(text, mustCompile(t, []Kind{Email}, emp).Find(text), Placeholder)
	// The e-mail address is found as without the pattern.
	if want := "id [EMPLOYEE], mail [EMAIL]."; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	// No built-in kind unless asked for.
	got = Mask(text, mustCompile(t, nil, emp).Find(text), Placeholder)
	if want := "id [EMPLOYEE], mail [EMPLOYEE]@example.org."; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	// What a built-in match leaves of a custom one is masked too.
	s := mustCompile(t, []Kind{Email}, Pattern{"line", `mail \S+`})
	got = Mask(text, s.Find(text), Placeholder)
	if want := "id EMP-0042, [LINE][EMAIL][LINE]"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	// Longer first, then the order of the patterns.
	s = mustCompile(t, nil, Pattern{"short", "ab"}, Pattern{"long", "abc"}, Pattern{"same", "abc"})
	ms := s.Find("xabcx")
	if want := []Match{{Kind: Custom, Start: 1, End: 4, Name: "long"}}; !slices.Equal(ms, want) {
		t.Errorf("%+v, want %+v", ms, want)
	}
	// An anchor sees the whole text, not the place where a search resumes.
	s = mustCompile(t, nil, Pattern{"first", `^a`}, Pattern{"word", `\bb`})
	if got := Mask("aaa abb", s.Find("aaa abb"), Placeholder); got != "[FIRST]aa abb" {
		t.Errorf("%q", got)
	}
	if ms := s.Find(""); ms != nil {
		t.Errorf("empty text: %+v", ms)
	}
}

// TestPrecedes holds the order by value: position first, whatever the lengths,
// then the longer, then the order of Kinds.
func TestPrecedes(t *testing.T) {
	at := func(k Kind, start, end int) Match { return Match{Kind: k, Start: start, End: end} }
	for _, c := range []struct {
		first, then Match
	}{
		{at(Custom, 0, 2), at(Custom, 1, 9)},
		{at(Custom, 0, 9), at(Custom, 0, 2)},
		{at(IBAN, 0, 2), at(Card, 0, 2)},
	} {
		if !precedes(c.first, c.then) || precedes(c.then, c.first) {
			t.Errorf("%+v does not come before %+v", c.first, c.then)
		}
	}
}

func TestScanBounds(t *testing.T) {
	refused := func(s *Scanner, text string, want error) {
		t.Helper()
		if _, err := s.Scan(text); !errors.Is(err, want) {
			t.Errorf("%d bytes: %v, want %v", len(text), err, want)
		}
		if ms := s.Find(text); !slices.Equal(ms, []Match{{Kind: Refused, Start: 0, End: len(text)}}) {
			t.Errorf("%d bytes: Find returns %d matches", len(text), len(ms))
		}
	}
	taken := func(s *Scanner, text string, n int) {
		t.Helper()
		if ms, err := s.Scan(text); err != nil || len(ms) != n {
			t.Errorf("%d bytes: %d matches, %v, want %d", len(text), len(ms), err, n)
		}
	}
	one := mustCompile(t, nil, Pattern{"a", "a"})
	taken(one, strings.Repeat("a", MaxMatches), MaxMatches)
	refused(one, strings.Repeat("a", MaxMatches+1), ErrTooManyMatches)
	two := mustCompile(t, nil, Pattern{"a", "a"}, Pattern{"b", "b"})
	half := strings.Repeat("a", MaxMatches/2)
	taken(two, half+strings.Repeat("b", MaxMatches/2), MaxMatches)
	refused(two, half+strings.Repeat("b", MaxMatches/2+1), ErrTooManyMatches)
	taken(one, strings.Repeat(" ", MaxInput), 0)
	refused(one, strings.Repeat(" ", MaxInput+1), ErrInputTooLarge)
	// New has no such bounds.
	if _, err := New().Scan(strings.Repeat(" ", MaxInput+1)); err != nil {
		t.Error(err)
	}
}

// TestRescanBound: a pattern without a longest match may read to the end of
// the text after each match, so its matches are bounded by the length of the
// text.
func TestRescanBound(t *testing.T) {
	pad := func(unit string, n int) string {
		return strings.Repeat(unit, n) + strings.Repeat(" ", MaxInput-n*len(unit))
	}
	most := MaxRescan / MaxInput
	for _, c := range []struct {
		expr      string
		unbounded bool
	}{
		{"a+b|a", true},
		{"a(?:x*y)?", true},
		{"(?:a|x{2,})", true},
		{"a{1,1000}b|a", false},
		{"a", false},
	} {
		s := mustCompile(t, nil, Pattern{"p", c.expr})
		if _, err := s.Scan(pad("a", most)); err != nil {
			t.Errorf("%q: %d matches: %v", c.expr, most, err)
		}
		_, err := s.Scan(pad("a", most+1))
		if got := errors.Is(err, ErrTooManyMatches); got != c.unbounded {
			t.Errorf("%q: %d matches: %v", c.expr, most+1, err)
		}
	}
}

// TestCompiledStaysLinear: from 64 KiB to 1 MiB a linear search takes ×16 as
// long, a quadratic one ×256; see TestLongRunsStayLinear for the threshold.
func TestCompiledStaysLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("MiB inputs")
	}
	s := mustCompile(t, nil, Pattern{"nested", `(?:a+)+b`}, Pattern{"choice", `(?:a|aa)+c`}, Pattern{"preferred", `x+y|x`})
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
	// The last one has an x every 4 KiB: within MaxRescan at 64 KiB, at it at
	// 512 KiB, past it (and refused at once) beyond.
	for _, unit := range []string{"a", "ab ", "x" + strings.Repeat("x", 4095)} {
		small, big := timeOf(unit, 64<<10), timeOf(unit, 1<<20)
		t.Logf("%.8q: 64 KiB %v, 1 MiB %v", unit, small, big)
		if big > 64*small+100*time.Millisecond {
			t.Errorf("%.8q: 64 KiB in %v but 1 MiB in %v: not linear", unit, small, big)
		}
	}
}

func FuzzCompile(f *testing.F) {
	f.Add(`EMP-\d{4}`, "id EMP-0042 jean@example.org")
	f.Add(`a+b|a`, "aaaa")
	f.Add(`\B|(?i)x{2,}$`, "XXx")
	f.Add(`(?m)^\s*\S+`, " a\n b")
	f.Add(`[^\x00-\x{10FFFF}]`, "\xff")
	f.Add(`.`, "\xff\xfe é")
	f.Fuzz(func(t *testing.T, expr, text string) {
		s, err := Compile(Kinds, []Pattern{{"p", expr}})
		if err != nil {
			return
		}
		ms, err := s.Scan(text)
		if err != nil {
			return
		}
		covered := make([]bool, len(text))
		end := 0
		for _, m := range ms {
			if m.Start < end || m.End <= m.Start || m.End > len(text) || (m.Name != "") != (m.Kind == Custom) {
				t.Fatalf("%q on %q: match %+v after %d", expr, text, m, end)
			}
			end = m.End
			for i := m.Start; i < m.End; i++ {
				covered[i] = true
			}
		}
		// Every byte of every match of the pattern is masked, and the pattern
		// takes at least one.
		for _, at := range s.patterns[0].re.FindAllStringIndex(text, -1) {
			if at[1] == at[0] {
				t.Fatalf("%q matches nothing at %d of %q", expr, at[0], text)
			}
			for i := at[0]; i < at[1]; i++ {
				if !covered[i] {
					t.Fatalf("%q on %q: byte %d in clear", expr, text, i)
				}
			}
		}
	})
}
