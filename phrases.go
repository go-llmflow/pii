package pii

import (
	"fmt"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MaxTerms is the most terms Phrases takes. A term is at most MaxLen bytes.
const MaxTerms = 1000

// Fold says what Phrases does not tell apart.
type Fold struct {
	// Case: upper and lower case are one (Unicode simple case folding).
	Case bool
	// Diacritics: a letter and the same letter with marks are one.
	Diacritics bool
	// WholeWord: an occurrence with a letter, a digit or a mark just before
	// or after it is not one.
	WholeWord bool
}

// Phrases returns a Scanner that finds the terms, and nothing else, as
// matches of kind Phrase.
//
// Terms and text are compared in their compatibility decomposition (NFKD), so
// that a composed and a decomposed letter are one, and so are a ligature, a
// full-width form or a no-break space and their plain forms. Format
// characters, such as a soft hyphen or a zero-width space, are passed over.
// Offsets are those of the original text, and a match never cuts a character:
// "f" finds the whole of the ligature "ﬁ".
//
// Every byte of every occurrence is covered. Where two occurrences overlap,
// the second match is only what the first leaves of its own.
//
// It refuses more than MaxTerms terms, a term longer than MaxLen bytes or not
// valid UTF-8, and a term of which nothing is left once folded.
func Phrases(terms []string, o Fold) (*Scanner, error) {
	if len(terms) > MaxTerms {
		return nil, fmt.Errorf("pii: %d terms, at most %d", len(terms), MaxTerms)
	}
	p := &phrases{o: o, nodes: []node{{}}}
	for i, t := range terms {
		if len(t) > MaxLen || !utf8.ValidString(t) {
			return nil, fmt.Errorf("pii: term %d is longer than %d bytes or not UTF-8", i, MaxLen)
		}
		folded, _ := p.fold(t)
		if len(folded) == 0 {
			return nil, fmt.Errorf("pii: term %d is empty once folded", i)
		}
		p.add(folded)
	}
	p.link()
	return &Scanner{phrases: p}, nil
}

// phrases is an Aho-Corasick automaton over folded bytes, so that a search
// reads the text once, whatever the number of terms.
type phrases struct {
	o     Fold
	nodes []node // nodes[0] is the root
}

type node struct {
	next map[byte]int32
	// fail is the node of the longest proper suffix of this one's path that
	// is in the tree; out is the nearest node on that chain that ends a term.
	fail, out int32
	// term is the length of the term ending here, or 0.
	term int32
}

func (p *phrases) add(t []byte) {
	n := int32(0)
	for _, c := range t {
		m, ok := p.nodes[n].next[c]
		if !ok {
			m = int32(len(p.nodes))
			p.nodes = append(p.nodes, node{})
			if p.nodes[n].next == nil {
				p.nodes[n].next = map[byte]int32{}
			}
			p.nodes[n].next[c] = m
		}
		n = m
	}
	p.nodes[n].term = int32(len(t))
}

// link sets fail and out, breadth first: both point to shallower nodes.
func (p *phrases) link() {
	queue := []int32{0}
	for i := 0; i < len(queue); i++ {
		n := queue[i]
		for c, m := range p.nodes[n].next {
			queue = append(queue, m)
			if n == 0 {
				continue // fail and out are the root
			}
			f := p.step(p.nodes[n].fail, c)
			p.nodes[m].fail = f
			if p.nodes[f].term > 0 {
				p.nodes[m].out = f
			} else {
				p.nodes[m].out = p.nodes[f].out
			}
		}
	}
}

// step follows byte c from node n, falling back along the suffixes.
func (p *phrases) step(n int32, c byte) int32 {
	for {
		if m, ok := p.nodes[n].next[c]; ok {
			return m
		}
		if n == 0 {
			return 0
		}
		n = p.nodes[n].fail
	}
}

// foldRune appends the folded form of r to dst.
func (p *phrases) foldRune(dst []byte, r rune) []byte {
	if r >= utf8.RuneSelf {
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], r)
		if d := norm.NFKD.Properties(buf[:n]).Decomposition(); d != nil {
			// A decomposition of the tables is already a full one.
			for len(d) > 0 {
				c, size := utf8.DecodeRune(d)
				dst = p.foldPlain(dst, c)
				d = d[size:]
			}
			return dst
		}
		// Hangul syllables are decomposed by rule, not by table.
		if r >= 0xAC00 && r <= 0xD7A3 {
			for _, c := range string(norm.NFKD.Append(nil, buf[:n]...)) {
				dst = p.foldPlain(dst, c)
			}
			return dst
		}
	}
	return p.foldPlain(dst, r)
}

// foldPlain folds a rune that has no decomposition.
func (p *phrases) foldPlain(dst []byte, r rune) []byte {
	if unicode.Is(unicode.Cf, r) || p.o.Diacritics && unicode.Is(unicode.Mn, r) {
		return dst
	}
	if p.o.Case {
		// The least rune of the fold orbit stands for all of them.
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		r = least
	}
	return utf8.AppendRune(dst, r)
}

// fold returns s folded and, for each folded byte, the offset in s of the
// character it comes from. A byte that is not UTF-8 is folded to 0xFF, which
// no term holds.
func (p *phrases) fold(s string) (folded []byte, from []int32) {
	folded = make([]byte, 0, len(s))
	from = make([]int32, 0, len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			folded = append(folded, 0xFF)
		} else {
			folded = p.foldRune(folded, r)
		}
		for len(from) < len(folded) {
			from = append(from, int32(i))
		}
		i += size
	}
	return folded, from
}

// wordRune reports whether r is part of a word. utf8.RuneError, which is what
// the edges of a text decode to, is not.
func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }

// find returns the occurrences of the terms in text, the longest one ending
// at each place, and false when there are more than limit.
func (p *phrases) find(text string, limit int) ([]Match, bool) {
	folded, from := p.fold(text)
	var out []Match
	n := int32(0)
	for i, c := range folded {
		n = p.step(n, c)
		end := i + 1
		m := n
		if p.nodes[m].term == 0 {
			m = p.nodes[m].out
		}
		if m == 0 {
			continue
		}
		after, _ := utf8.DecodeRune(folded[end:])
		// Without Diacritics a mark left after the last letter belongs to it:
		// "e" is not found in "é". With WholeWord, a word rune after ends none.
		if unicode.IsMark(after) || p.o.WholeWord && wordRune(after) {
			continue
		}
		// The terms ending here, longest first: the first that may start where
		// it does covers the others.
		for ; m != 0; m = p.nodes[m].out {
			start := end - int(p.nodes[m].term)
			if p.o.WholeWord {
				if before, _ := utf8.DecodeLastRune(folded[:start]); wordRune(before) {
					continue
				}
			}
			if len(out) == limit {
				return nil, false
			}
			out = append(out, Match{Kind: Phrase, Start: int(from[start]), End: p.endOf(text, int(from[i]))})
			break
		}
	}
	return out, true
}

// endOf is the offset after the character at i and after what follows it that
// folds to nothing: the marks and format characters that are part of it.
func (p *phrases) endOf(text string, i int) int {
	_, size := utf8.DecodeRuneInString(text[i:])
	end := i + size
	var buf [4 * utf8.UTFMax]byte
	for end < len(text) {
		r, size := utf8.DecodeRuneInString(text[end:])
		if !unicode.In(r, unicode.Mn, unicode.Cf) || len(p.foldRune(buf[:0], r)) > 0 {
			break
		}
		end += size
	}
	return end
}
