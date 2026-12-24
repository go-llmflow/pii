package pii

import (
	"regexp"
	"sort"
)

// ---- US Social Security number ----
//
// Nine digits, area (3), group (2) and serial (4), written "AAA-GG-SSSS" or
// run together. The number has no check digit; what can be refused is what is
// never assigned: area 000, 666 and 900-999, group 00, serial 0000 (the SSA's
// rules, kept by the randomization of 25 June 2011; read in
// https://en.wikipedia.org/wiki/Social_Security_number, the SSA's own page
// refusing automated fetches).
//
// Both dashes or neither: "12345-6789" is a ZIP+4 code.
var ssnRE = regexp.MustCompile(`[0-9]{3}-[0-9]{2}-[0-9]{4}|[0-9]{9}`)

// ValidSSN reports whether s (9 digits, no dashes) is in an assignable range.
func ValidSSN(s string) bool {
	if len(s) != 9 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	area := s[:3]
	return area != "000" && area != "666" && area[0] != '9' && s[3:5] != "00" && s[5:] != "0000"
}

func findSSN(s string) []Match { return findSSNBeside(s, nil) }

// findSSNBeside is findSSN for a text where the other kinds found masked.
func findSSNBeside(s string, masked []Match) []Match {
	var out []Match
	scan(ssnRE, ssnClass, s, true, func(a, b int) (int, bool) {
		if gluedBefore(s, a, masked) || gluedAfter(s, b, masked) {
			return 0, false
		}
		var d [9]byte
		n := 0
		for i := a; i < b; i++ {
			if s[i] != '-' {
				d[n] = s[i]
				n++
			}
		}
		if !ValidSSN(string(d[:n])) {
			return 0, false
		}
		out = append(out, Match{Kind: SSN, Start: a, End: b})
		return b, true
	})
	return out
}

// gluedBefore reports that the number at i is the tail of something longer: a
// letter or digit touches it, or a "." or "-" after a digit does (a decimal, a
// version, a longer dashed reference). Punctuation after a word does not hide
// a value ("SSN...123-45-6789"), nor does a "." or "-" after a value another
// kind masks (a card number, a dash, a phone number), unless the number itself
// would start inside an address ("192.168.1.250 200 5120"): a phone or card
// match may swallow the "1." of the next number. So does a number
// after a ":" inside one, the last group of an IPv6 address, unless the value
// holds nothing but "::" before the number: "SSN ::123-45-6789" is punctuation
// and an SSN far more likely than an address and a reference.
func gluedBefore(s string, i int, masked []Match) bool {
	c := before(s, i)
	if c == ':' {
		k := startOf(masked, i)
		return k >= 0 && k < i && s[k:i] != "::"
	}
	return isAlnum(c) ||
		(c == '.' || c == '-') && i >= 2 && isDigit(s[i-2]) && (!within(masked, i-2) || inAddress(masked, i))
}

// inAddress reports whether byte i is part of an IP address of m.
func inAddress(m []Match, i int) bool {
	k := indexOf(m, i)
	return k >= 0 && (m[k].Kind == IPv4 || m[k].Kind == IPv6)
}

// gluedAfter is the same on the other side.
func gluedAfter(s string, i int, masked []Match) bool {
	return isAlnum(after(s, i)) || joinedAfter(s, i, masked)
}

// joinedAfter reports a "." or "-" at i that carries the number on to a digit
// no other kind masks.
func joinedAfter(s string, i int, masked []Match) bool {
	c := after(s, i)
	return (c == '.' || c == '-') && isDigit(after(s, i+1)) && !within(masked, i+1)
}

// within reports whether byte i is part of a match of m.
func within(m []Match, i int) bool { return startOf(m, i) >= 0 }

// startOf is where the match of m holding byte i starts, or -1.
func startOf(m []Match, i int) int {
	if k := indexOf(m, i); k >= 0 {
		return m[k].Start
	}
	return -1
}

// indexOf is the index of the match of m holding byte i, or -1. The matches are
// ordered and do not overlap.
func indexOf(m []Match, i int) int {
	k := sort.Search(len(m), func(k int) bool { return m[k].End > i })
	if k < len(m) && m[k].Start <= i {
		return k
	}
	return -1
}

// ---- North American Numbering Plan ----
//
// "(NPA) NXX-XXXX" and "NPA-NXX-XXXX" (dash, dot or space), with an optional
// country code 1 or +1. N is 2-9 and neither the area code nor the exchange is
// an N11 service code
// (https://en.wikipedia.org/wiki/North_American_Numbering_Plan). Ten digits run
// together are not taken: any ten-digit reference would be. A separate kind
// from Phone, whose French and E.164 behaviour it leaves alone.
var nanpRE = regexp.MustCompile(`(?:\+?1[ .-]?)?(?:\([2-9][0-9]{2}\)[ .-]?[2-9][0-9]{2}[ .-]?|[2-9][0-9]{2}[ .-][2-9][0-9]{2}[ .-])[0-9]{4}`)

func findNANP(s string) []Match { return findNANPBeside(s, nil) }

// findNANPBeside is findNANP for a text where the other kinds found masked.
func findNANPBeside(s string, masked []Match) []Match {
	var out []Match
	scan(nanpRE, nanpClass, s, true, func(a, b int) (int, bool) {
		// "(" and "+" start a number whatever precedes them: "call(212)".
		if isDigit(s[a]) && (gluedBefore(s, a, masked) || before(s, a) == '+') {
			return 0, false
		}
		// Nor does a number take for its country code the last digit of what
		// another kind masks: "10.0.0.1 212-555-1234" starts at "212".
		if s[a] == '1' && within(masked, a) && !isDigit(s[a+1]) {
			return 0, false
		}
		// Letters after it do not hide it ("x56", "ext. 5"), as for Phone.
		if isDigit(after(s, b)) || joinedAfter(s, b, masked) || !nanpCodes(s[a:b]) {
			return 0, false
		}
		out = append(out, Match{Kind: PhoneNANP, Start: a, End: b})
		return b, true
	})
	return out
}

// nanpCodes refuses an N11 area code or exchange in t, a text nanpRE matched.
func nanpCodes(t string) bool {
	var d [11]byte
	n := 0
	for i := 0; i < len(t); i++ {
		if isDigit(t[i]) {
			d[n] = t[i]
			n++
		}
	}
	ten := d[n-10 : n]
	return !(ten[1] == '1' && ten[2] == '1') && !(ten[4] == '1' && ten[5] == '1')
}
