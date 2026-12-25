package pii

import (
	"strings"
	"unicode/utf8"
)

// Hiding one value can let another be read beside it: a phone number refused
// because ".4111111111111111" carries it on is a phone number once the card is
// a placeholder. settle searches the masked text until nothing new is found.
//
// What a whole pass over the masked text uncovers is followed around the
// matches just added: a long chain of values joined by dots gives up one at a
// time, and a whole pass for each would be quadratic. Those windows are only a
// shortcut. A value can be read far from what was masked, and a window cut
// inside one can read otherwise than the text does, so settle ends on a whole
// pass which finds nothing.
//
// The input is untrusted, so the number of whole passes is bounded: at most
// maxWhole of them may find something. A text which still gives up a value
// after that is not worth reading further, and is masked entirely.

// near is how far from a match just added a window looks for another one it
// uncovers.
const near = 16

// reach is how far on each side of a match just added the text is searched: a
// value of MaxLen bytes starting or ending near it, and what is around that
// value.
const reach = MaxLen + 2*near

// wide replaces reach once a whole pass has found what the windows of reach had
// missed: a window cut inside the value before the one it looks for reads both
// otherwise, and e-mail addresses run together then give up one per whole pass.
// A wide window holds that neighbour entire, and its own neighbours.
const wide = 4 * reach

// maxWhole is the number of whole passes of one settle which may find
// something. With the pass which finds nothing, settle reads the whole text at
// most maxWhole+1 times.
const maxWhole = 4

// settle adds to found, ordered and without overlap, what pass finds in text
// once found is masked, until there is nothing more.
func settle(text string, found []Match, pass func(string) []Match) []Match {
	out, _ := settleCounting(text, found, pass)
	return out
}

// settleCounting is settle, and reports the whole passes it made.
func settleCounting(text string, found []Match, pass func(string) []Match) ([]Match, int) {
	// With nothing masked the text is the one pass has read.
	if len(found) == 0 {
		return found, 0
	}
	span := reach
	for n := 1; ; n++ {
		fresh := revealed(text, 0, len(text), found, pass)
		if len(fresh) == 0 {
			return found, n
		}
		if n > maxWhole {
			return everything(text, found[0].Kind), n
		}
		found = grow(text, found, fresh, span, pass)
		span = wide
	}
}

// everything covers all of text with matches of kind, none longer than MaxLen
// and none cutting a rune: once masked, nothing of text is left to read.
func everything(text string, kind Kind) []Match {
	var out []Match
	for start := 0; start < len(text); {
		end := min(start+MaxLen, len(text))
		for back := 0; back < utf8.UTFMax-1 && end < len(text) && !utf8.RuneStart(text[end]); back++ {
			end--
		}
		out = append(out, Match{Kind: kind, Start: start, End: end})
		start = end
	}
	return out
}

// settleMore settles with again when it holds more than out, which is settled.
func settleMore(text string, out, with []Match, pass func(string) []Match) []Match {
	if len(with) == len(out) {
		return with
	}
	return settle(text, with, pass)
}

// grow adds to found the matches of fresh, then what each batch uncovers within
// span of it, until a batch uncovers nothing.
func grow(text string, found, fresh []Match, span int, pass func(string) []Match) []Match {
	if len(fresh) == 0 {
		return found
	}
	// at holds, for each byte, one more than the index in all of the match
	// holding it, 0 for none: adding a match then costs its length.
	all := make([]Match, 0, len(found)+len(fresh))
	at := make([]int32, len(text))
	add := func(ms []Match) {
		for _, m := range ms {
			all = append(all, m)
			for i := m.Start; i < m.End; i++ {
				at[i] = int32(len(all))
			}
		}
	}
	add(found)
	var in []Match
	masked := func(from, to int) []Match {
		in = in[:0]
		for k := from; k < to; {
			if at[k] == 0 {
				k++
				continue
			}
			m := all[at[k]-1]
			in = append(in, m)
			k = m.End
		}
		return in
	}
	for len(fresh) > 0 {
		add(fresh)
		fresh = around(text, fresh, span, masked, pass)
	}
	out := make([]Match, 0, len(all))
	for i := 0; i < len(text); {
		if at[i] == 0 {
			i++
			continue
		}
		m := all[at[i]-1]
		out = append(out, m)
		i = m.End
	}
	return out
}

// around is what pass uncovers next to the matches of fresh, which are ordered.
// Those whose surroundings, span bytes on each side, meet are searched
// together, once. masked gives the matches that meet a window.
func around(text string, fresh []Match, span int, masked func(from, to int) []Match, pass func(string) []Match) []Match {
	var out []Match
	for i := 0; i < len(fresh); {
		from, to := max(fresh[i].Start-span, 0), min(fresh[i].End+span, len(text))
		j := i + 1
		for ; j < len(fresh) && fresh[j].Start-span <= to; j++ {
			to = min(fresh[j].End+span, len(text))
		}
		// Far from fresh, the text is as it was; at the edges of the window
		// it is cut short, and what is read there means nothing.
		for _, m := range revealed(text, from, to, masked(from, to), pass) {
			for i < j && fresh[i].End+near < m.Start {
				i++
			}
			if i < j && fresh[i].Start-near <= m.End {
				out = append(out, m)
			}
		}
		i = j
	}
	return out
}

// revealed is what pass finds in text[from:to] with the matches of masked
// replaced by their placeholders, apart from what touches a placeholder's own
// bytes. masked holds the matches that meet the window, in order.
func revealed(text string, from, to int, masked []Match, pass func(string) []Match) []Match {
	type hole struct {
		start, end int // in the masked window
		was        int // where the value ended in text
	}
	holes := make([]hole, 0, len(masked))
	var b strings.Builder
	b.Grow(to - from)
	last := from
	for _, m := range masked {
		b.WriteString(text[last:max(m.Start, from)])
		start := b.Len()
		b.WriteString(Placeholder(m))
		last = min(m.End, to)
		holes = append(holes, hole{start, b.Len(), last})
	}
	b.WriteString(text[last:to])
	var out []Match
	k, shift := 0, from // shift takes a position in the window back to text
	for _, m := range pass(b.String()) {
		for k < len(holes) && holes[k].end <= m.Start {
			shift = holes[k].was - holes[k].end
			k++
		}
		if k < len(holes) && holes[k].start < m.End {
			continue
		}
		out = append(out, Match{Kind: m.Kind, Start: m.Start + shift, End: m.End + shift})
	}
	return out
}
