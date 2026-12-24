package pii

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// TestFillCost: placing the US kinds costs nothing when there are none, and
// no more than ordering them when the other kinds cover them all.
func TestFillCost(t *testing.T) {
	text := "0123456789"
	out := []Match{{Kind: Phone, Start: 0, End: 10}}
	us := []Match{{Kind: SSN, Start: 0, End: 9}}
	// Empty but not nil: handing that to sort.Slice would allocate.
	none := []Match{}
	if n := testing.AllocsPerRun(100, func() { fill(text, out, none, holdsDigit) }); n != 0 {
		t.Errorf("nothing to place: %v allocations", n)
	}
	sorting := testing.AllocsPerRun(100, func() {
		sort.SliceStable(us, func(i, j int) bool { return us[i].Start < us[j].Start })
	})
	if n := testing.AllocsPerRun(100, func() { fill(text, out, us, holdsDigit) }); n != sorting {
		t.Errorf("all covered: %v allocations, ordering alone %v", n, sorting)
	}
}

func TestSSNAndNANP(t *testing.T) {
	cases := []struct{ text, want string }{
		{"SSN 123-45-6789.", "ssn=123-45-6789"},
		{"SSN: 123456789", "ssn=123456789"},
		{"SSN...123-45-6789", "ssn=123-45-6789"},
		{"name,123-45-6789,30", "ssn=123-45-6789"},
		{"000-45-6789 666-45-6789 900-45-6789 999-45-6789", ""},
		{"123-00-6789 123-45-0000", ""},
		{"ZIP+4 12345-6789 and 75007-1234, 123-456789, 12345-6789", ""},
		{"date 2026-12-24, 12-24-2026, 24/12/2026", ""},
		{"3.123456789 1-123456789 123456789.5 x123456789 1234567890", ""},
		{"call (212) 555-1234 now", "nanp=(212) 555-1234"},
		{"(212)555-1234", "nanp=(212)555-1234"},
		{"212-555-1234, 212.555.1234, 212 555 1234", "nanp=212-555-1234,nanp=212.555.1234,nanp=212 555 1234"},
		{"1-212-555-1234 and +1 (212) 555-1234", "nanp=1-212-555-1234,nanp=+1 (212) 555-1234"},
		// E.164 keeps winning, as before.
		{"+1 202 555 0143", "phone=+1 202 555 0143"},
		{"2125551234 112-555-1234 212-155-1234 911-555-1234 212-911-1234", ""},
		{"3.212-555-1234 212-555-12345 212-555-1234-5 x212-555-1234", ""},
		// An older kind wins over a newer one that overlaps it.
		{"212 555 0612 34 56 78", "nanp=212 555 ,phone=0612 34 56 78"},
		// ... and what it leaves of the newer value is still masked, on either
		// side, also when it displaced the older kind that hid it.
		{"+1 212 555 1234 646 555 9999", "phone=+1 212 555 1234 646,nanp= 555 9999"},
		{"+1 212 555 1234 646 555 9999 123456789.", "phone=+1 212 555 1234,card=646 555 9999 123456789"},
		// "(" starts a number; letters after one do not hide it.
		{"001-01-0001.(200)2000000", "ssn=001-01-0001,nanp=(200)2000000"},
		{"call(212) 555-1234", "nanp=(212) 555-1234"},
		{"212-555-1234x56 (212) 555-1234ext. 5", "nanp=212-555-1234,nanp=(212) 555-1234"},
		// Also right after a letter or digit that refused an earlier start.
		{"123-45-6781(212) 555-1234", "ssn=123-45-6781,nanp=(212) 555-1234"},
		{"call1(212) 555-1234 x1(212) 555-1234", "nanp=(212) 555-1234,nanp=(212) 555-1234"},
		{"x1+1 212 555 1234", "nanp=+1 212 555 1234"},
		// A dash or dot after a value another kind masks does not hide one.
		{"4111 1111 1111 1111-212-555-1234", "card=4111 1111 1111 1111,nanp=212-555-1234"},
		{"192.168.0.1-123-45-6789", "ipv4=192.168.0.1,ssn=123-45-6789"},
		{"123-45-6789-192.168.0.1 212-555-1234-192.168.0.1", "ssn=123-45-6789,ipv4=192.168.0.1,nanp=212-555-1234,ipv4=192.168.0.1"},
		{"10.0.0.1 212-555-1234 10.0.0.1(212) 555-1234", "ipv4=10.0.0.1,nanp=212-555-1234,ipv4=10.0.0.1,nanp=(212) 555-1234"},
		// A phone or card match that swallows "1." or "1-" does not hide the
		// number after it.
		{"+33 6 12 34 56 78 1.646 555 9999", "phone=+33 6 12 34 56 78 1.646,nanp= 555 9999"},
		{"+1 212 555 1234 1-646 555 9999", "phone=+1 212 555 1234 1-646,nanp= 555 9999"},
		{"646 555 9999 1 1-212-555-1234", "card=646 555 9999 1 1-212-555,nanp=-1234"},
		// The last group of an address does not start a number.
		{"192.168.1.250 200 5120", "ipv4=192.168.1.250"},
		{"10.0.0.123-45-6789", "ipv4=10.0.0.123"},
		{"2001:db8::250 200 5120", "ipv6=2001:db8::250"},
		{"2001:db8::123-45-6789", "ipv6=2001:db8::123"},
		// After a ":" that is not inside an address, it does.
		{"tel:212-555-1234", "nanp=212-555-1234"},
		{"10.0.0.1:212-555-1234", "ipv4=10.0.0.1,nanp=212-555-1234"},
		// "::" and digits alone is an address too, but punctuation before a
		// number is likelier: nothing of the number is left in clear.
		{"SSN ::123-45-6789", "ipv6=::123,ssn=-45-6789"},
		{"tel ::212-555-1234", "ipv6=::212,nanp=-555-1234"},
		// An address after a "." is none, so nothing is masked there and the
		// number still runs on into it.
		{"212-555-1234.192.168.0.1", ""},
		// After a number nothing masks, it still does.
		{"5-212-555-1234 212-555-1234-5", ""},
	}
	// A Swiss IBAN written in fours ends in one character on its own. Its "1"
	// is not the country code of the number that follows.
	ch := ibanFor("CH", "00762011623852951")
	ch = ch[:4] + " " + ch[4:8] + " " + ch[8:12] + " " + ch[12:16] + " " + ch[16:20] + " " + ch[20:]
	cases = append(cases, struct{ text, want string }{ch + " 212-555-1234", "iban=" + ch + ",nanp=212-555-1234"})
	s := New()
	for _, tc := range cases {
		if got := strings.Join(kinds(s.Find(tc.text), tc.text), ","); got != tc.want {
			t.Errorf("Find(%q) = %s, want %s", tc.text, got, tc.want)
		}
	}
	for _, k := range []Kind{SSN, PhoneNANP} {
		if got, ok := ParseKind(string(k)); !ok || got != k {
			t.Errorf("ParseKind(%s)", k)
		}
	}
}

// TestValidSSN compares ValidSSN with the rules written as numbers, over every
// area and the edges of group and serial.
func TestValidSSN(t *testing.T) {
	// Ten digits whose first nine are assignable: only the length refuses them.
	// Asked first, so that without that check an assertion fails, not a slice.
	if ValidSSN("1234567890") {
		t.Fatal("ValidSSN accepts ten digits")
	}
	for area := 0; area < 1000; area++ {
		for _, group := range []int{0, 1, 99} {
			for _, serial := range []int{0, 1, 9999} {
				s := fmt.Sprintf("%03d%02d%04d", area, group, serial)
				want := area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
				if ValidSSN(s) != want {
					t.Fatalf("ValidSSN(%s) = %v", s, !want)
				}
			}
		}
	}
	for _, s := range []string{"", "12345678", "1234567890", "12345678a"} {
		if ValidSSN(s) {
			t.Errorf("ValidSSN(%q)", s)
		}
	}
}
