package cli

import (
	"testing"

	"filippo.io/age"
)

func TestValidateRecipient(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	good := id.Recipient().String()
	legacy, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 keys are refused

	cases := []struct {
		backend, r string
		ok         bool
	}{
		{"age", good, true},
		{"age", "", false},
		{"age", "age1notvalid", false},
		{"age", id.String(), false},                 // a secret key is not a recipient
		{"age", legacy.Recipient().String(), false}, // X25519: not for new recipients
		{"age", good[:len(good)-1], false},
		{"gpg", "alice@example.com", true},
		{"gpg", "0123456789ABCDEF", true},
		{"gpg", "", false},
		{"gpg", "--recipient", false}, // would be parsed as a gpg option
		{"gpg", "-r", false},
		{"gpg", "two words", false},
		{"gpg", "tab\tsep", false},
		{"gpg", "line\nbreak", false},
	}
	for _, c := range cases {
		err := validateRecipient(c.backend, c.r)
		if (err == nil) != c.ok {
			t.Errorf("validateRecipient(%q, %q) = %v, want ok=%v", c.backend, c.r, err, c.ok)
		}
	}
}
