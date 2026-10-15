package password

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestGenerateLengthAndCharset(t *testing.T) {
	for _, n := range []int{1, 8, 20, 1024} {
		p, err := Generate(rand.Reader, n, Letters+Digits)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != n {
			t.Fatalf("len = %d, want %d", len(p), n)
		}
		for _, c := range p {
			if !strings.ContainsRune(Letters+Digits, c) {
				t.Fatalf("unexpected character %q", c)
			}
		}
	}
}

func TestGenerateRejectsBadInput(t *testing.T) {
	for _, n := range []int{-1, 0, MaxLength + 1} {
		if _, err := Generate(rand.Reader, n, Letters); err == nil {
			t.Errorf("length %d accepted", n)
		}
	}
	if _, err := Generate(rand.Reader, 5, ""); err == nil {
		t.Error("empty charset accepted")
	}
}

// With a 72-character set, bytes 216..255 must be discarded; a modulo-only
// implementation would turn them into biased output.
func TestGenerateDiscardsBiasedBytes(t *testing.T) {
	charset := Letters + Digits + Symbols // 72 chars, limit = 216
	src := append(bytes.Repeat([]byte{255}, 100), 0, 1, 2)
	src = append(src, bytes.Repeat([]byte{0}, 64)...)
	p, err := Generate(bytes.NewReader(src), 3, charset)
	if err != nil {
		t.Fatal(err)
	}
	if p != "abc" {
		t.Fatalf("got %q, want %q (high bytes should be skipped)", p, "abc")
	}
}

func TestGenerateUniformish(t *testing.T) {
	counts := map[rune]int{}
	p, err := Generate(rand.Reader, MaxLength, "ab")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range p {
		counts[c]++
	}
	if counts['a'] < 400 || counts['b'] < 400 {
		t.Fatalf("suspicious distribution: %v", counts)
	}
}

func TestGenerateShortRandomSource(t *testing.T) {
	if _, err := Generate(bytes.NewReader([]byte{1, 2}), 10, Letters); err == nil {
		t.Fatal("expected error from exhausted source")
	}
}
