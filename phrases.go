package pii

import (
	"fmt"
	"slices"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// MaxTerms is the most terms Phrases takes. A term is at most MaxLen bytes.
	MaxTerms = 1000
	// MaxFolded is the most bytes all the terms may hold once folded, which
	// bounds the memory of a scanner: one character may fold to many bytes.
	MaxFolded = 1 << 17
)

// Fold says what Phrases does not tell apart.
type Fold struct {
	// Case: upper and lower case are one (Unicode simple case folding), except
	// that U+0345, the Greek ypogegrammi, which is a combining mark, stays
	// apart from iota: "αι" does not find "ᾳ".
	Case bool
	// Diacritics: a letter and the same letter with non-spacing or enclosing
	// marks are one. Spacing marks, the vowel signs of Indic scripts among
	// them, still tell words apart.
	Diacritics bool
	// WholeWord: an occurrence with a letter, a digit or a mark just before
	// or after it is not one. "Acme™" and "Acme²" hold the word "Acme".
	WholeWord bool
}

// Phrases returns a Scanner that finds the terms, and nothing else, as
// matches of kind Phrase.
//
// Terms and text are compared in their compatibility decomposition (NFKD), so
// that a composed and a decomposed letter are one, and so are a ligature, a
// full-width form or a no-break space and their plain forms. Format
// characters, such as a soft hyphen or a zero-width space, are passed over.
// Runs of spaces and line breaks are not folded together. Offsets are those of
// the original text, and a match never cuts a character: "f" finds the whole of
// the ligature "ﬁ".
//
// Every byte of every occurrence is covered. Where two occurrences overlap,
// the second match is only what the first leaves of its own.
//
// It refuses more than MaxTerms terms, a term longer than MaxLen bytes or not
// valid UTF-8, a term of which nothing is left once folded, and terms of more
// than MaxFolded bytes in all once folded.
func Phrases(terms []string, o Fold) (*Scanner, error) {
	if len(terms) > MaxTerms {
		return nil, fmt.Errorf("pii: %d terms, at most %d", len(terms), MaxTerms)
	}
	p := &phrases{o: o, nodes: []node{{}}}
	total := 0
	for i, t := range terms {
		if len(t) > MaxLen || !utf8.ValidString(t) {
			return nil, fmt.Errorf("pii: term %d is longer than %d bytes or not UTF-8", i, MaxLen)
		}
		folded, _ := p.fold(t)
		if len(folded) == 0 {
			return nil, fmt.Errorf("pii: term %d is empty once folded", i)
		}
		if total += len(folded); total > MaxFolded {
			return nil, fmt.Errorf("pii: terms of more than %d bytes once folded", MaxFolded)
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
	if unicode.Is(unicode.Cf, r) || p.o.Diacritics && unicode.In(r, unicode.Mn, unicode.Me) {
		return dst
	}
	if p.o.Case && !unicode.IsMark(r) {
		// The least rune of the fold orbit that is not a mark stands for all
		// of them: the orbit of the Greek iota holds U+0345, a mark, and a
		// mark after an occurrence ends none.
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if !unicode.IsMark(f) {
				least = min(least, f)
			}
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
	canonical(folded, from)
	return folded, from
}

// mark is one combining mark of a run: its class, its bytes and their origin.
type mark struct {
	class uint8
	b     string
	from  int32
}

// canonical puts each run of combining marks of folded in the order of their
// combining classes, as NFKD does, moving from along: two texts that write the
// same marks in another order are the same.
func canonical(folded []byte, from []int32) {
	var run []mark
	start := 0
	for i := 0; i <= len(folded); {
		var class uint8
		size := 1
		if i < len(folded) {
			_, size = utf8.DecodeRune(folded[i:])
			class = norm.NFD.Properties(folded[i : i+size]).CCC()
		}
		if class != 0 {
			if len(run) == 0 {
				start = i
			}
			run = append(run, mark{class, string(folded[i : i+size]), from[i]})
		} else if len(run) > 0 {
			slices.SortStableFunc(run, func(a, b mark) int { return int(a.class) - int(b.class) })
			at := start
			for _, m := range run {
				for j := range len(m.b) {
					folded[at], from[at] = m.b[j], m.from
					at++
				}
			}
			run = run[:0]
		}
		i += size
	}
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
		if unicode.IsMark(after) || p.o.WholeWord && end < len(folded) && wordRune(beside(text, folded, from, end, i)) {
			continue
		}
		// The terms ending here, longest first: the first that may start where
		// it does covers the others.
		for ; m != 0; m = p.nodes[m].out {
			start := end - int(p.nodes[m].term)
			if p.o.WholeWord && start > 0 {
				_, size := utf8.DecodeLastRune(folded[:start])
				if wordRune(beside(text, folded, from, start-size, start)) {
					continue
				}
			}
			if len(out) == limit {
				return nil, false
			}
			// Marks put in order may come from any of the characters.
			first, last := slices.Min(from[start:end]), slices.Max(from[start:end])
			out = append(out, Match{Kind: Phrase, Start: int(first), End: p.endOf(text, int(last))})
			break
		}
	}
	return out, true
}

// beside is the rune next to an occurrence, whose folded form starts at
// folded[j]; folded[in] is a byte of the occurrence. It is the character of the
// text, so that the "TM" of "™" is no letter, unless that character is also
// part of the occurrence.
func beside(text string, folded []byte, from []int32, j, in int) rune {
	if from[j] != from[in] {
		r, _ := utf8.DecodeRuneInString(text[from[j]:])
		return r
	}
	r, _ := utf8.DecodeRune(folded[j:])
	return r
}

// endOf is the offset after the character at i and after what follows it that
// folds to nothing: the marks and format characters that are part of it.
func (p *phrases) endOf(text string, i int) int {
	_, size := utf8.DecodeRuneInString(text[i:])
	end := i + size
	var buf [4 * utf8.UTFMax]byte
	for end < len(text) {
		r, size := utf8.DecodeRuneInString(text[end:])
		if !unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) || len(p.foldRune(buf[:0], r)) > 0 {
			break
		}
		end += size
	}
	return end
}
