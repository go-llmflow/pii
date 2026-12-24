package pii

import (
	"fmt"
	"strings"
	"testing"
)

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
		{"212 555 0612 34 56 78", "phone=0612 34 56 78"},
	}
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
