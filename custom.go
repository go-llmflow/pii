package pii

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"unicode/utf8"
)

const (
	// Custom is a match of one of the patterns given to Compile.
	Custom Kind = "custom"
	// Phrase is a match of one of the terms given to Phrases.
	Phrase Kind = "phrase"
	// Refused covers a text that Find could not search within its bounds.
	Refused Kind = "refused"
)

// Bounds of a scanner from Compile or Phrases. A pattern or a term may come
// from someone else than the operator of the program, and so may the text.
const (
	// MaxPatterns is the most patterns Compile takes.
	MaxPatterns = 64
	// MaxExprLen is the longest expression of a pattern, in bytes.
	MaxExprLen = 1 << 10
	// MaxNameLen is the longest name of a pattern, in bytes: a mask may write
	// it once per match.
	MaxNameLen = 64
	// MaxProgram is the most instructions one pattern may compile to. A pattern
	// estimated larger from its parsed expression is refused before anything is
	// built from it. A repetition count is bounded at 1000 by regexp/syntax
	// itself.
	MaxProgram = 10_000
	// MaxInput is the longest text, in bytes, searched for patterns or terms.
	// One search of Go's regexp is linear in the text, at a cost proportional
	// to the size of the program.
	MaxInput = 1 << 20
	// MaxMatches is the most occurrences of patterns and terms in one text.
	MaxMatches = 10_000
	// MaxWork bounds the time of one Scan over all the patterns, in program
	// instructions times bytes read. A pattern of p instructions reads the
	// whole text once, and after each of its matches the search may read on,
	// for a longer one that is preferred, as far as the longest match of the
	// pattern: to the end of the text if it has *, + or {n,}, as "a+b|a" on a
	// long run of "a" does. So a pattern costs p × (length of the text +
	// matches × that distance), and the sum may not pass MaxWork. A pattern of
	// 20 instructions with a + may match about 100 times in MaxInput bytes,
	// and one of more than 2048 cannot search that much. The bound is not a
	// short one: a Scan that spends all of it can take tens of seconds of CPU
	// (over 20 were measured on a loaded machine) and takes no context to stop
	// it, so limit concurrency or the text where that matters.
	MaxWork int64 = 1 << 31
)

var (
	// ErrInputTooLarge is Scan's refusal of a text longer than MaxInput.
	ErrInputTooLarge = errors.New("pii: text is longer than MaxInput")
	// ErrTooManyMatches is Scan's refusal of a text with more than
	// MaxMatches occurrences.
	ErrTooManyMatches = errors.New("pii: too many occurrences (MaxMatches)")
	// ErrTooMuchWork is Scan's refusal of a search that would pass MaxWork.
	ErrTooMuchWork = errors.New("pii: patterns cost too much on this text (MaxWork)")
)

// Pattern is a caller's own kind of value: a regular expression in the syntax
// of package regexp, and the name its matches carry.
type Pattern struct{ Name, Expr string }

type pattern struct {
	name string
	re   *regexp.Regexp
	// size is the number of instructions of the program.
	size int64
	// longest is at least the length of the longest match, or MaxInput.
	longest int
}

// Compile returns a Scanner for the given kinds and patterns. Unlike New, it
// takes kinds as given: nil selects no built-in kind; pass Kinds for all.
//
// A pattern is refused when it has no name or one longer than MaxNameLen,
// when its expression is longer than MaxExprLen, does not parse, would
// compile to more than MaxProgram instructions, or can match the empty
// string. As in package regexp, the matches of one pattern do not overlap and
// the first alternative that matches wins: "Bob|Bobby" matches "Bob" in
// "Bobby".
func Compile(kinds []Kind, pats []Pattern) (*Scanner, error) {
	s := &Scanner{kinds: map[Kind]bool{}, budget: MaxWork}
	for _, k := range kinds {
		if _, ok := ParseKind(string(k)); !ok {
			return nil, fmt.Errorf("pii: unknown kind %q", k)
		}
		s.kinds[k] = true
	}
	if len(pats) > MaxPatterns {
		return nil, fmt.Errorf("pii: %d patterns, at most %d", len(pats), MaxPatterns)
	}
	for i, p := range pats {
		c, err := compilePattern(p)
		if err != nil {
			return nil, fmt.Errorf("pii: pattern %d: %w", i, err)
		}
		s.patterns = append(s.patterns, c)
	}
	return s, nil
}

func compilePattern(p Pattern) (pattern, error) {
	var none pattern
	if p.Name == "" {
		return none, errors.New("no name")
	}
	if len(p.Name) > MaxNameLen {
		return none, fmt.Errorf("name of %d bytes, at most %d", len(p.Name), MaxNameLen)
	}
	if len(p.Expr) > MaxExprLen {
		return none, fmt.Errorf("expression of %d bytes, at most %d", len(p.Expr), MaxExprLen)
	}
	tree, err := syntax.Parse(p.Expr, syntax.Perl)
	if err != nil {
		return none, err
	}
	// The size is judged on the tree first, so that a program far too large is
	// never built, and then on the program: the estimate may be somewhat under.
	tooLarge := fmt.Errorf("more than %d instructions", MaxProgram)
	if instructions(tree) > MaxProgram {
		return none, tooLarge
	}
	if matchesEmpty(tree) {
		return none, errors.New("can match the empty string")
	}
	// syntax.Compile returns no error for a parsed tree.
	prog, _ := syntax.Compile(tree.Simplify())
	if len(prog.Inst) > MaxProgram {
		return none, tooLarge
	}
	re, err := regexp.Compile(p.Expr)
	return pattern{p.Name, re, int64(len(prog.Inst)), longest(tree)}, err
}

// instructions estimates the size of the program of r, up to MaxProgram+1.
func instructions(r *syntax.Regexp) int {
	n := 2
	switch r.Op {
	case syntax.OpLiteral:
		n = len(r.Rune)
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		n = 1
	case syntax.OpRepeat:
		// Each copy takes one instruction to be optional.
		n = 1
	case syntax.OpAlternate:
		n += len(r.Sub)
	}
	for _, sub := range r.Sub {
		n = min(n+instructions(sub), MaxProgram+1)
	}
	if r.Op == syntax.OpRepeat {
		// x{n,} is n copies and a loop, and x{0} still takes an instruction.
		times := r.Max
		if times < 0 {
			times = r.Min + 1
		}
		n = min(n*max(1, times), MaxProgram+1)
	}
	return n
}

// longest is at least the length in bytes of the longest match of r, or
// MaxInput when there is none shorter.
func longest(r *syntax.Regexp) int {
	n := 0
	switch r.Op {
	case syntax.OpLiteral:
		n = utf8.UTFMax * len(r.Rune)
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		n = utf8.UTFMax
	case syntax.OpStar, syntax.OpPlus:
		return MaxInput
	case syntax.OpAlternate:
		for _, sub := range r.Sub {
			n = max(n, longest(sub))
		}
		return n
	}
	for _, sub := range r.Sub {
		n = min(n+longest(sub), MaxInput)
	}
	if r.Op == syntax.OpRepeat {
		if r.Max < 0 {
			return MaxInput
		}
		// Both factors are small enough for int64, not for a 32-bit int.
		n = int(min(int64(n)*int64(r.Max), MaxInput))
	}
	return n
}

// matchesEmpty reports whether r can match without taking a byte, anywhere in
// a text. Trying r on "" would not tell: \B matches nowhere there.
func matchesEmpty(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpNoMatch, syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return false
	case syntax.OpCapture, syntax.OpPlus:
		return matchesEmpty(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min == 0 || matchesEmpty(r.Sub[0])
	case syntax.OpConcat:
		for _, sub := range r.Sub {
			if !matchesEmpty(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range r.Sub {
			if matchesEmpty(sub) {
				return true
			}
		}
		return false
	}
	// The empty match, the assertions, * and ?.
	return true
}

// Scan is Find with the refusals named. Only a scanner from Compile with
// patterns, or from Phrases, refuses: ErrInputTooLarge, ErrTooManyMatches,
// ErrTooMuchWork.
func (s *Scanner) Scan(text string) ([]Match, error) {
	if s.patterns == nil && s.phrases == nil {
		return s.builtin(text), nil
	}
	if len(text) > MaxInput {
		return nil, ErrInputTooLarge
	}
	var own []Match
	work := s.budget
	// A pattern takes no byte of an empty text, whose length divides below.
	for i := 0; i < len(s.patterns) && text != ""; i++ {
		p := s.patterns[i]
		pass := p.size * int64(len(text))
		if pass > work {
			return nil, ErrTooMuchWork
		}
		// What one more match may cost; a pattern that matches nothing at
		// all has a longest match of 0.
		each := p.size * int64(max(1, min(p.longest, len(text))))
		left := MaxMatches - len(own)
		allowed := int(min(int64(left), (work-pass)/each))
		// One more than is allowed is enough to refuse.
		found := p.re.FindAllStringIndex(text, allowed+1)
		if len(found) > allowed {
			if allowed < left {
				return nil, ErrTooMuchWork
			}
			return nil, ErrTooManyMatches
		}
		work -= pass + int64(len(found))*each
		for _, at := range found {
			own = append(own, Match{Kind: Custom, Start: at[0], End: at[1], Name: p.name})
		}
	}
	if s.phrases != nil {
		// A scanner has patterns or phrases, never both.
		var ok bool
		if own, ok = s.phrases.find(text, MaxMatches); !ok {
			return nil, ErrTooManyMatches
		}
	}
	// Where two of the caller's own start together, the longer names the value.
	sort.SliceStable(own, func(i, j int) bool { return precedes(own[i], own[j]) })
	return fill(text, s.builtin(text), own, anyPart), nil
}
