// Package pii finds personal data in text: e-mail addresses, phone numbers
// (E.164, French and North American), IBANs, French and US social security
// numbers, payment card numbers and IP addresses.
//
// Every recogniser that has a check digit uses it — mod-97 for IBAN (ISO
// 13616) and NIR (INSEE), Luhn for cards (ISO/IEC 7812-1 annex B) — and IP
// addresses are confirmed by net/netip, so a match is a value that could be
// real, not merely something with the right number of digits. Phone numbers
// and e-mail addresses have no checksum; they are matched on their format
// (E.164 and the French national plan; a practical subset of RFC 5322).
//
// A caller's own values are found by [Compile], which adds regular
// expressions, and [Phrases], which looks terms up.
//
// The package only finds; what to do with a match is the caller's choice.
// [Mask] replaces matches, and [MaxLen] bounds the length of a match of the
// built-in kinds so that a caller masking a stream knows how much text to
// hold back.
package pii

import (
	"sort"
	"strings"
)

// Kind is a type of personal data.
type Kind string

const (
	Email Kind = "email"
	Phone Kind = "phone"
	IBAN  Kind = "iban"
	NIR   Kind = "nir"
	Card  Kind = "card"
	IPv4  Kind = "ipv4"
	IPv6  Kind = "ipv6"
	// SSN is a US Social Security number.
	SSN Kind = "ssn"
	// PhoneNANP is a North American phone number in its national form.
	PhoneNANP Kind = "nanp"
)

// Kinds lists every kind, in the order overlapping matches are preferred
// when they start at the same place and have the same length: checksum-
// validated kinds first.
var Kinds = []Kind{IBAN, NIR, Card, Email, IPv6, IPv4, Phone, PhoneNANP, SSN}

// ParseKind returns the Kind named s.
func ParseKind(s string) (Kind, bool) {
	for _, k := range Kinds {
		if string(k) == s {
			return k, true
		}
	}
	return "", false
}

// MaxLen is the longest match, in bytes, of a built-in kind: an e-mail
// address of at most 254 bytes (RFC 5321 §4.5.3.1.3 path limit). A streaming
// caller of a [New] scanner that holds back the last MaxLen bytes never
// releases the beginning of a match whose end it has not seen yet. It does
// not bound what [Compile] and [Phrases] find: do not stream through those.
const MaxLen = 254

// Match is one finding: text[Start:End] is a value of the kind.
type Match struct {
	Kind       Kind
	Start, End int
	// Name is the Pattern.Name of a Custom match, empty for every other.
	Name string
}

// Scanner finds what it was made for. It is safe for concurrent use.
type Scanner struct {
	kinds    map[Kind]bool
	patterns []pattern
	phrases  *phrases
	// budget is MaxWork for a scanner with patterns; a test lowers it.
	budget int64
}

// New returns a Scanner for the given kinds, or every kind when none is
// given. An unknown kind is ignored by Find; use ParseKind to validate names.
func New(kinds ...Kind) *Scanner {
	if len(kinds) == 0 {
		kinds = Kinds
	}
	s := &Scanner{kinds: map[Kind]bool{}}
	for _, k := range kinds {
		s.kinds[k] = true
	}
	return s
}

// Find returns the matches in text, ordered by position and without overlap.
// Where two candidates overlap, the one that starts first wins, then the
// longer one, then the one earlier in Kinds. One exception: a shortened
// phone number (see findPhone) gives way to any other that overlaps it, so
// that shortening one value never leaves part of another in clear.
//
// SSN and PhoneNANP are placed last, in what the other kinds leave: those are
// found exactly as without them. Where one of them overlaps an SSN or a
// PhoneNANP, what it leaves of that value is a match of its own, so a match
// of these two kinds may be only part of a value. The same holds, after them,
// for Custom and Phrase matches: the built-in kinds are found as without the
// patterns or terms, which mask what is left of each of their values.
//
// A scanner from Compile or Phrases has bounds (see [Scanner.Scan]). Past
// one, Find returns a single Refused match covering the whole text, so that
// masking what Find returns never lets a value through.
func (s *Scanner) Find(text string) []Match {
	ms, err := s.Scan(text)
	if err != nil {
		return []Match{{Kind: Refused, Start: 0, End: len(text)}}
	}
	return ms
}

// builtin finds the built-in kinds s was made for.
func (s *Scanner) builtin(text string) []Match {
	var all []candidate
	var us []Match
	for _, k := range Kinds {
		if !s.kinds[k] {
			continue
		}
		if wf, ok := candidateFinders[k]; ok {
			all = append(all, wf(text)...)
			continue
		}
		if usFinders[k] != nil {
			continue // below, beside what the other kinds found
		}
		for _, m := range finders[k](text) {
			all = append(all, candidate{Match: m})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		if a.End != b.End {
			return a.End > b.End
		}
		return rank[a.Kind] < rank[b.Kind]
	})
	var out []Match
	var last uint8
	end := 0
	for _, c := range all {
		if c.Start < end {
			if c.level < last {
				// The number given way to may still be one before c.
				if m, ok := phoneBefore(text, out[len(out)-1].Start, c.Start); ok {
					out[len(out)-1] = m
					out = append(out, c.Match)
				} else {
					out[len(out)-1] = c.Match
				}
				last, end = c.level, c.End
			}
			continue
		}
		out = append(out, c.Match)
		last, end = c.level, c.End
	}
	for _, k := range Kinds {
		if find := usFinders[k]; find != nil && s.kinds[k] {
			us = append(us, find(text, out)...)
		}
	}
	return fill(text, out, us, holdsDigit)
}

// holdsDigit is what a part of an SSN or a NANP number must hold to be masked.
func holdsDigit(part string) bool { return strings.ContainsAny(part, "0123456789") }

// anyPart keeps every part: any byte of a caller's own value is secret.
func anyPart(string) bool { return true }

// precedes orders candidates: by position, the longer first, then by Kinds.
func precedes(a, b Match) bool {
	if a.Start != b.Start {
		return a.Start < b.Start
	}
	if a.End != b.End {
		return a.End > b.End
	}
	return rank[a.Kind] < rank[b.Kind]
}

// fill adds to out, ordered and without overlap, what it leaves uncovered of
// each match of us, where keep wants it. One pass over both.
func fill(text string, out, us []Match, keep func(string) bool) []Match {
	if len(us) == 0 {
		return out
	}
	// By position alone, what was in order where two start together kept so.
	sort.SliceStable(us, func(i, j int) bool { return us[i].Start < us[j].Start })
	var add []Match
	done, i := 0, 0 // the end of what us covers so far; the next of out
	for _, u := range us {
		for at := max(u.Start, done); at < u.End; {
			for i < len(out) && out[i].End <= at {
				i++
			}
			stop, next := u.End, u.End
			if i < len(out) && out[i].Start < u.End {
				stop, next = max(out[i].Start, at), out[i].End
			}
			if stop > at && keep(text[at:stop]) {
				add = append(add, Match{Kind: u.Kind, Start: at, End: stop, Name: u.Name})
			}
			at = next
		}
		done = max(done, u.End)
	}
	if len(add) == 0 {
		return out
	}
	out = append(out, add...)
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// candidate is a match before overlaps are resolved. A candidate gives way to
// one of a lower level that overlaps it.
type candidate struct {
	Match
	level uint8
}

// levelShort is a phone number shortened to stop before another value.
const levelShort = 1

// Mask returns text with each match replaced by repl(m). The matches must
// be ordered and must not overlap, as Find returns them.
func Mask(text string, matches []Match, repl func(Match) string) string {
	var b strings.Builder
	last := 0
	for _, m := range matches {
		b.WriteString(text[last:m.Start])
		b.WriteString(repl(m))
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String()
}

// Placeholder is the default replacement: in capitals between brackets, the
// name of a Custom match, or else the kind, "[IBAN]".
func Placeholder(m Match) string {
	label := string(m.Kind)
	if m.Name != "" {
		label = m.Name
	}
	return "[" + strings.ToUpper(label) + "]"
}

// rank orders kinds as in Kinds (built once: Find used to build it on every
// call).
var rank = func() map[Kind]int {
	r := map[Kind]int{}
	for i, k := range Kinds {
		r[k] = i
	}
	return r
}()

// candidateFinders are the recognisers that can return weak candidates.
var candidateFinders = map[Kind]func(string) []candidate{
	Phone: phoneCandidates,
}

var finders = map[Kind]func(string) []Match{
	Email: findEmail,
	Phone: findPhone,
	IBAN:  findIBAN,
	NIR:   findNIR,
	Card:  findCard,
	IPv4:  findIPv4,
	IPv6:  findIPv6,

	SSN:       findSSN,
	PhoneNANP: findNANP,
}

// usFinders look for a value knowing what the other kinds mask.
var usFinders = map[Kind]func(s string, masked []Match) []Match{
	SSN:       findSSNBeside,
	PhoneNANP: findNANPBeside,
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// before and after return the byte around a candidate, 0 at the edges.
func before(s string, i int) byte {
	if i == 0 {
		return 0
	}
	return s[i-1]
}

func after(s string, i int) byte {
	if i >= len(s) {
		return 0
	}
	return s[i]
}
