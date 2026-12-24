package pii

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func mustPhrases(t testing.TB, o Fold, terms ...string) *Scanner {
	t.Helper()
	s, err := Phrases(terms, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPhrasesRefuses(t *testing.T) {
	long := strings.Repeat("a", MaxLen+1)
	for _, term := range []string{"", long, "a\xff", "\u00ad", "\u0301"} {
		if _, err := Phrases([]string{term}, Fold{Diacritics: true}); err == nil {
			t.Errorf("%q accepted", term)
		}
	}
	many := make([]string, MaxTerms+1)
	for i := range many {
		many[i] = strconv.Itoa(i)
	}
	if _, err := Phrases(many, Fold{}); err == nil {
		t.Error("too many terms accepted")
	}
	mustPhrases(t, Fold{}, many[:MaxTerms]...)
	mustPhrases(t, Fold{}, long[1:], "\u0301")
	// U+FDFA is 3 bytes and folds to 33.
	wide := make([]string, MaxFolded/(33*84)+1)
	for i := range wide {
		wide[i] = strings.Repeat("\ufdfa", 84)
	}
	if _, err := Phrases(wide, Fold{}); err == nil {
		t.Error("too many folded bytes accepted")
	}
	mustPhrases(t, Fold{}, wide[1:]...)
}

func TestPhrasesFind(t *testing.T) {
	all := Fold{Case: true, Diacritics: true, WholeWord: true}
	for _, c := range []struct {
		terms      []string
		o          Fold
		text, want string
	}{
		{[]string{"Durand"}, Fold{}, "Durand, DURAND", "*, DURAND"},
		{[]string{"Durand"}, Fold{Case: true}, "Durand, DURAND", "*, *"},
		{[]string{"helene"}, all, "Hélène et He\u0301le\u0300ne.", "* et *."},
		{[]string{"Hélène"}, Fold{}, "Helene He\u0301le\u0300ne", "Helene *"},
		{[]string{"e"}, Fold{}, "é e\u0301 e", "é e\u0301 *"},
		{[]string{"e"}, Fold{Diacritics: true}, "é e\u0301", "* *"},
		{[]string{"Ana"}, Fold{WholeWord: true}, "Anaïs Ana, xAna Ana2 Ana", "Anaïs *, xAna Ana2 *"},
		{[]string{"Ana"}, Fold{}, "Anaïs xAna", "*ïs x*"},
		{[]string{"f"}, Fold{}, "a ﬁ b", "a * b"},
		{[]string{"fin"}, Fold{}, "ﬁn", "*"},
		{[]string{"ab"}, Fold{}, "ａｂ a\u00adb a\u200bb ab\u00ad.", "* * * *."},
		{[]string{"a b"}, Fold{}, "a\u00a0b", "*"},
		{[]string{"가"}, Fold{}, "가 \u1100\u1161", "* *"},
		{[]string{"ß"}, Fold{Case: true}, "ẞ ß", "* *"},
		{[]string{"k"}, Fold{Case: true}, "\u212a K", "* *"},
		// Overlapping occurrences: every byte of each is covered.
		{[]string{"abc", "bcd"}, Fold{}, "abcd", "**"},
		{[]string{"abcd", "bc"}, Fold{}, "abcd", "*"},
		{[]string{"aa"}, Fold{}, "aaa", "**"},
		// A longer term that is not a whole word gives way to a shorter one.
		{[]string{"xa b", "b"}, Fold{WholeWord: true}, "yxa b", "yxa *"},
		{[]string{"a"}, Fold{}, "\xffa\xff", "\xff*\xff"},
		{[]string{"a"}, Fold{}, "", ""},
		// Folding case loses nothing: the orbit of the Greek iota holds a mark.
		{[]string{"Γεωργ"}, Fold{Case: true}, "Γεωργίου Γεωργιου", "*ίου *ιου"},
		{[]string{"Κα"}, Fold{Case: true, Diacritics: true}, "Και ΚΑΙ", "*ι *Ι"},
		{[]string{"α\u0345"}, Fold{Case: true}, "ᾳ ᾼ", "* *"},
		// Marks in another order are the same marks.
		{[]string{"ệ"}, Fold{}, "ệ ê\u0323 e\u0302\u0323 ẹ\u0302.", "* * * *."},
		{[]string{"Việt"}, Fold{Case: true, WholeWord: true}, "VIÊ\u0323T.", "*."},
		{[]string{"ậ"}, Fold{}, "â\u0323x", "*x"},
		{[]string{"a\u0323"}, Fold{}, "a\u0302\u0323 a\u0323\u0302", "a\u0302\u0323 a\u0323\u0302"},
		{[]string{"\u0301"}, Fold{}, "a\u0301\u0323", "a*\u0323"},
		// Enclosing marks are diacritics too.
		{[]string{"Durand"}, Fold{Diacritics: true}, "Durand\u20dd.", "*."},
		{[]string{"Durand"}, Fold{}, "Durand\u20dd", "Durand\u20dd"},
		// A whole word is judged on the text, not on its decomposition.
		{[]string{"Acme"}, Fold{WholeWord: true}, "Acme™ Acme² Acmeé ™Acme éAcme", "*™ *² Acmeé ™* éAcme"},
		{[]string{"f"}, Fold{WholeWord: true}, "ﬁ f", "ﬁ *"},
		{[]string{"i"}, Fold{WholeWord: true}, "ﬁ i", "ﬁ *"},
	} {
		s := mustPhrases(t, c.o, c.terms...)
		ms := s.Find(c.text)
		got := Mask(c.text, ms, func(Match) string { return "*" })
		if got != c.want {
			t.Errorf("%q in %q with %+v: %q, want %q", c.terms, c.text, c.o, got, c.want)
		}
		for _, m := range ms {
			if m.Kind != Phrase || m.Name != "" {
				t.Errorf("match %+v", m)
			}
		}
	}
}

func TestPhrasesBounds(t *testing.T) {
	s := mustPhrases(t, Fold{}, "a")
	if ms, err := s.Scan(strings.Repeat("a", MaxMatches)); err != nil || len(ms) != MaxMatches {
		t.Errorf("%d matches, %v", len(ms), err)
	}
	if _, err := s.Scan(strings.Repeat("a", MaxMatches+1)); !errors.Is(err, ErrTooManyMatches) {
		t.Error(err)
	}
	if _, err := s.Scan(strings.Repeat(" ", MaxInput+1)); !errors.Is(err, ErrInputTooLarge) {
		t.Error(err)
	}
}

func FuzzPhrasesOffsets(f *testing.F) {
	f.Add("helene", "Hélène et He\u0301le\u0300ne", true, true, true)
	f.Add("f", "a ﬁ b", false, false, false)
	f.Add("ab", "ａｂ a\u00adb ab\u200b.", true, false, false)
	f.Add("가", "가 \u1100\u1161\u11a8", false, true, false)
	f.Add("\u1100", "각", false, false, false)
	f.Add("a\u0308", "ä a\u0308\u0323", false, false, true)
	f.Add("1", "½ ① 1\ufdfa", true, true, true)
	f.Add("Γεωργ", "Γεωργίου ᾳ", true, false, false)
	f.Add("ệ", "ê\u0323 e\u0302\u0323", false, false, true)
	f.Add("Acme", "Acme™ Acme\u20dd", false, true, true)
	f.Fuzz(func(t *testing.T, term, text string, fc, fd, fw bool) {
		o := Fold{Case: fc, Diacritics: fd, WholeWord: fw}
		s, err := Phrases([]string{term}, o)
		if err != nil {
			return
		}
		ms, err := s.Scan(text)
		if err != nil {
			return
		}
		end := 0
		for _, m := range ms {
			// Offsets are those of the text, ordered, and cut no character.
			cut := func(i int) bool { return i < len(text) && !utf8.RuneStart(text[i]) && utf8.ValidString(text) }
			if m.Start < end || m.End <= m.Start || m.End > len(text) || cut(m.Start) || cut(m.End) {
				t.Fatalf("%q in %q with %+v: match %+v after %d", term, text, o, m, end)
			}
			end = m.End
		}
		// The first match is a whole occurrence: it folds to what holds the term.
		if len(ms) > 0 {
			want, _ := s.phrases.fold(term)
			got, _ := s.phrases.fold(text[ms[0].Start:ms[0].End])
			if !bytes.Contains(got, want) {
				t.Fatalf("%q in %q with %+v: %+v folds to %q, not %q", term, text, o, ms[0], got, want)
			}
		}
		// Folding case as well loses nothing.
		if !fc {
			wider := o
			wider.Case = true
			all, err := mustPhrases(t, wider, term).Scan(text)
			if err != nil {
				return
			}
			for _, m := range ms {
				for i := m.Start; i < m.End; i++ {
					if !slices.ContainsFunc(all, func(a Match) bool { return a.Start <= i && i < a.End }) {
						t.Fatalf("%q in %q with %+v: byte %d lost by folding case", term, text, o, i)
					}
				}
			}
		}
		// Canonically equivalent texts are one.
		if utf8.ValidString(text) {
			other, err := s.Scan(norm.NFD.String(text))
			if err == nil && (len(other) == 0) != (len(ms) == 0) {
				t.Fatalf("%q in %q with %+v: %d matches, %d once decomposed", term, text, o, len(ms), len(other))
			}
		}
		// A term is found where it is written as such, on a word of its own.
		if at := " " + term + " "; utf8.ValidString(text) && len(text) < 1<<10 {
			got, err := s.Scan(at)
			if err != nil || !slices.ContainsFunc(got, func(m Match) bool { return m.Start >= 1 && m.Start < len(at)-1 }) {
				t.Fatalf("%q not found in itself with %+v: %+v, %v", term, o, got, err)
			}
		}
	})
}
