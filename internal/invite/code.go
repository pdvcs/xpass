// Package invite implements one-time invite codes for joining a shared store.
//
// A code is 7 words from the BIP-39 English word list (wordlist.txt, from
// https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt). The list
// has 2048 words, so each word carries 11 bits: 70 random bits and a 7-bit
// check that catches typos. Any 4 leading letters identify a word.
//
// The code is stretched with scrypt and the result keys everything written to
// the synced folder (see files.go), so somebody who can read the folder can
// test a guess only at the cost of one scrypt run, against 2^70 codes.
package invite

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

//go:embed wordlist.txt
var wordlistText string

var (
	words    []string
	byPrefix map[string]int // first 4 letters (or the whole word if shorter) -> index
)

func init() {
	words = strings.Fields(wordlistText)
	if len(words) != 2048 {
		panic("invite: word list must have 2048 words")
	}
	byPrefix = make(map[string]int, len(words))
	for i, w := range words {
		p := prefix(w)
		if _, dup := byPrefix[p]; dup {
			panic("invite: word list prefixes are not unique: " + w)
		}
		byPrefix[p] = i
	}
}

func prefix(w string) string {
	if len(w) > 4 {
		return w[:4]
	}
	return w
}

const (
	// NumWords is the number of words in a code.
	NumWords = 7
	// secretBits is how many bits of a code are random.
	secretBits = 70
	checkBits  = NumWords*11 - secretBits
	secretLen  = (secretBits + 7) / 8
)

// Code is the random part of an invite code.
type Code [secretLen]byte

// New returns a fresh random code.
func New() (Code, error) {
	var c Code
	if _, err := rand.Read(c[:]); err != nil {
		return c, err
	}
	c[secretLen-1] &= 0xff &^ (1<<(secretLen*8-secretBits) - 1) // keep only secretBits bits
	return c, nil
}

func (c Code) check() uint32 {
	sum := sha256.Sum256(append([]byte("xpass invite check\x00"), c[:]...))
	return uint32(sum[0]) >> (8 - checkBits)
}

// bit returns bit i of the code followed by its check, most significant first.
func (c Code) bit(i int) uint32 {
	if i < secretBits {
		return uint32(c[i/8]>>(7-i%8)) & 1
	}
	return (c.check() >> (checkBits - 1 - (i - secretBits))) & 1
}

// Words returns the code as words.
func (c Code) Words() []string {
	out := make([]string, NumWords)
	for w := range out {
		var idx uint32
		for b := 0; b < 11; b++ {
			idx = idx<<1 | c.bit(w*11+b)
		}
		out[w] = words[idx]
	}
	return out
}

// String returns the code as words joined by hyphens.
func (c Code) String() string { return strings.Join(c.Words(), "-") }

// ErrCheck means the words are valid but do not form a code: a typo, or a
// word in the wrong place.
var ErrCheck = errors.New("the invite code does not check out: a word is mistyped or out of order")

// Parse reads a code typed by a person. Words may be separated by spaces,
// hyphens, dots or commas, in any case, and each may be shortened to its
// first 4 letters.
func Parse(s string) (Code, error) {
	var c Code
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '-' || r == '.' || r == ',' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(fields) != NumWords {
		return c, fmt.Errorf("an invite code has %d words, not %d", NumWords, len(fields))
	}
	var bits []uint32
	for _, f := range fields {
		idx, ok := lookup(f)
		if !ok {
			return c, fmt.Errorf("%q is not a word used in invite codes", f)
		}
		for b := 10; b >= 0; b-- {
			bits = append(bits, uint32(idx>>b)&1)
		}
	}
	for i := 0; i < secretBits; i++ {
		c[i/8] |= byte(bits[i] << (7 - i%8))
	}
	var check uint32
	for _, b := range bits[secretBits:] {
		check = check<<1 | b
	}
	if check != c.check() {
		return c, ErrCheck
	}
	return c, nil
}

// lookup finds the word f stands for: the word itself, or a shortening of
// at least 4 letters.
func lookup(f string) (int, bool) {
	idx, ok := byPrefix[prefix(f)]
	if !ok {
		return 0, false
	}
	w := words[idx]
	if len(f) < 4 && f != w {
		return 0, false
	}
	return idx, strings.HasPrefix(w, f)
}
