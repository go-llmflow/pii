package pii

import (
	"strings"
	"testing"
)

// phoneBefore never cuts a run of digits: "+1234567" is too short to be a
// number, and no prefix of the next group completes it.
func TestPhoneBeforeEndsAtASeparator(t *testing.T) {
	const s = "+1234567 890123456789 x"
	if m, ok := phoneBefore(s, 0, len(s)-1); ok {
		t.Errorf("phoneBefore(%q) = %q, want no number", s, s[m.Start:m.End])
	}
}

// A shortened phone number that a card takes over from must not leave the
// number before the card in clear (found by FuzzFind).
func TestPhoneBeforeStrongerMatch(t *testing.T) {
	const card = "55599991567897" // passes Luhn
	for _, c := range []struct{ text, want string }{
		{"+10 000000 646 " + card, "phone=+10 000000,card=646 " + card},
		{"+100000000 646 " + card, "phone=+100000000,card=646 " + card},
		// Nothing before the card is a number: the card alone, as before.
		{"+1 646 " + card, "card=646 " + card},
	} {
		ms := New().Find(c.text)
		if got := strings.Join(kinds(ms, c.text), ","); got != c.want {
			t.Errorf("%q: %s, want %s", c.text, got, c.want)
		}
		masked := Mask(c.text, ms, Placeholder)
		if again := New().Find(masked); len(again) != 0 {
			t.Errorf("%q masked to %q still has %+v", c.text, masked, again)
		}
	}
}
