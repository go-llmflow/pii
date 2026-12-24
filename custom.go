package pii

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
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
	// MaxProgram is the most instructions the regexp/syntax program of one
	// pattern may have. A repetition count is bounded at 1000 by
	// regexp/syntax itself.
	MaxProgram = 10_000
	// MaxInput is the longest text, in bytes, searched for patterns or terms.
	// One search of Go's regexp is linear in the text, at a cost proportional
	// to the size of the program.
	MaxInput = 1 << 20
	// MaxMatches is the most occurrences of patterns and terms in one text.
	MaxMatches = 10_000
	// MaxRescan bounds what a pattern with an unbounded repetition (*, + or
	// {n,}) costs beyond one pass. After each of its matches the search may
	// read on to the end of the text, for a longer one that is preferred: "a+b|a"
	// on a long run of "a" does. So such a pattern may match at most MaxRescan
	// divided by the length of the text times (128 times in MaxInput bytes,
	// MaxMatches times in 13 KiB). A pattern of bounded length has no such
	// limit.
	MaxRescan = 1 << 27
)

var (
	// ErrInputTooLarge is Scan's refusal of a text longer than MaxInput.
	ErrInputTooLarge = errors.New("pii: text is longer than MaxInput")
	// ErrTooManyMatches is Scan's refusal of a text with more than
	// MaxMatches occurrences, or more than MaxRescan allows a pattern.
	ErrTooManyMatches = errors.New("pii: too many occurrences (MaxMatches, MaxRescan)")
)

// Pattern is a caller's own kind of value: a regular expression in the syntax
// of package regexp, and the name its matches carry.
type Pattern struct{ Name, Expr string }

type pattern struct {
	name string
	re   *regexp.Regexp
	// unbounded: the pattern has no longest match, see MaxRescan.
	unbounded bool
}

// limit is the most matches p may have in a text of n > 0 bytes.
func (p pattern) limit(n int) int {
	if p.unbounded {
		return min(MaxMatches, MaxRescan/n)
	}
	return MaxMatches
}

// Compile returns a Scanner for the given kinds and patterns. Unlike New, it
// takes kinds as given: nil selects no built-in kind; pass Kinds for all.
//
// A pattern is refused when it has no name, when its expression is longer
// than MaxExprLen, does not parse, compiles to more than MaxProgram
// instructions, or can match the empty string.
func Compile(kinds []Kind, pats []Pattern) (*Scanner, error) {
	s := &Scanner{kinds: map[Kind]bool{}}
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
			return nil, fmt.Errorf("pii: pattern %d (%q): %w", i, p.Name, err)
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
	if len(p.Expr) > MaxExprLen {
		return none, fmt.Errorf("expression of %d bytes, at most %d", len(p.Expr), MaxExprLen)
	}
	tree, err := syntax.Parse(p.Expr, syntax.Perl)
	if err != nil {
		return none, err
	}
	// The size is read before regexp builds its matchers on the program.
	// syntax.Compile returns no error for a parsed tree.
	prog, _ := syntax.Compile(tree.Simplify())
	if len(prog.Inst) > MaxProgram {
		return none, fmt.Errorf("program of %d instructions, at most %d", len(prog.Inst), MaxProgram)
	}
	if matchesEmpty(tree) {
		return none, errors.New("can match the empty string")
	}
	re, err := regexp.Compile(p.Expr)
	return pattern{p.Name, re, unbounded(tree)}, err
}

// unbounded reports whether r has a repetition without an upper count.
func unbounded(r *syntax.Regexp) bool {
	if r.Op == syntax.OpStar || r.Op == syntax.OpPlus || r.Op == syntax.OpRepeat && r.Max < 0 {
		return true
	}
	return slices.ContainsFunc(r.Sub, unbounded)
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
// patterns, or from Phrases, refuses: ErrInputTooLarge, ErrTooManyMatches.
func (s *Scanner) Scan(text string) ([]Match, error) {
	if s.patterns == nil && s.phrases == nil {
		return s.builtin(text), nil
	}
	if len(text) > MaxInput {
		return nil, ErrInputTooLarge
	}
	var own []Match
	// A pattern takes no byte of an empty text, and limit divides by its length.
	for i := 0; i < len(s.patterns) && text != ""; i++ {
		p := s.patterns[i]
		allowed := min(p.limit(len(text)), MaxMatches-len(own))
		// One more than is allowed is enough to refuse.
		found := p.re.FindAllStringIndex(text, allowed+1)
		if len(found) > allowed {
			return nil, ErrTooManyMatches
		}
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
