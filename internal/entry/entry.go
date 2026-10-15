// Package entry reads and writes the plaintext of a password entry.
//
// An entry is text. The first line is the password. Every other line is
// either a field, written "key: value", or a free-form note. Parsing is
// lossless: Bytes returns what was parsed (apart from normalising line
// endings and ensuring a final newline), so notes are never lost.
//
// A field line is a key (a letter followed by letters, digits, '_' or '-'),
// a colon, then a space or tab (or nothing, for an empty value). The space
// matters: "https://example.com" and "username:bob" are notes, not fields.
// Keys are case-insensitive. If a key appears more than once, the first
// occurrence wins. The first line is always the password, even if it looks
// like a field.
package entry

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// PasswordKey is the pseudo-field naming the first line.
const PasswordKey = "password"

// Well-known field keys written by the CLI.
const (
	Username = "username"
	URL      = "url"
)

type Entry struct {
	lines []string // without line terminators; lines[0] is the password
}

// New returns an entry holding only a password.
func New(password string) *Entry {
	return &Entry{lines: []string{password}}
}

// Parse splits data into lines. It never fails.
func Parse(data []byte) *Entry {
	s := string(data)
	if s == "" {
		return &Entry{}
	}
	lines := strings.Split(s, "\n")
	if lines[len(lines)-1] == "" { // from the final newline
		lines = lines[:len(lines)-1]
	}
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return &Entry{lines: lines}
}

// Bytes returns the entry as text with "\n" line endings and a final newline.
func (e *Entry) Bytes() []byte {
	if len(e.lines) == 0 {
		return nil
	}
	return []byte(strings.Join(e.lines, "\n") + "\n")
}

// Password returns the first line.
func (e *Entry) Password() string {
	if len(e.lines) == 0 {
		return ""
	}
	return e.lines[0]
}

// parseField splits a field line. ok is false for notes.
func parseField(line string) (key, value string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i <= 0 || ValidateKey(line[:i]) != nil {
		return "", "", false
	}
	rest := line[i+1:]
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", "", false
	}
	return line[:i], strings.TrimSpace(rest), true
}

// Get returns the value of a field, or the password for the key "password".
func (e *Entry) Get(key string) (string, bool) {
	if strings.EqualFold(key, PasswordKey) {
		return e.Password(), len(e.lines) > 0
	}
	for i := 1; i < len(e.lines); i++ {
		if k, v, ok := parseField(e.lines[i]); ok && strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// Set replaces the first field with this key, keeping its spelling, or
// appends a new lower-case one. The key "password" is reserved.
func (e *Entry) Set(key, value string) error {
	if strings.EqualFold(key, PasswordKey) {
		return errors.New(`"password" is the first line and cannot be set as a field`)
	}
	if err := ValidateKey(key); err != nil {
		return err
	}
	value = strings.TrimSpace(value)
	if err := ValidateValue(value); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	if len(e.lines) == 0 {
		e.lines = []string{""}
	}
	for i := 1; i < len(e.lines); i++ {
		if k, _, ok := parseField(e.lines[i]); ok && strings.EqualFold(k, key) {
			e.lines[i] = k + ": " + value
			return nil
		}
	}
	e.lines = append(e.lines, strings.ToLower(key)+": "+value)
	return nil
}

// Remove deletes the first field with this key, leaving every other line
// alone. It reports whether there was one. The password cannot be removed.
func (e *Entry) Remove(key string) bool {
	if strings.EqualFold(key, PasswordKey) {
		return false
	}
	for i := 1; i < len(e.lines); i++ {
		if k, _, ok := parseField(e.lines[i]); ok && strings.EqualFold(k, key) {
			e.lines = append(e.lines[:i], e.lines[i+1:]...)
			return true
		}
	}
	return false
}

// SetPassword replaces the first line, leaving the rest of the entry alone.
// Unlike field values, the password is not trimmed: spaces may be part of it.
func (e *Entry) SetPassword(password string) error {
	if password == "" {
		return errors.New("password must not be empty")
	}
	if strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("password must be a single line")
	}
	if len(e.lines) == 0 {
		e.lines = []string{password}
		return nil
	}
	e.lines[0] = password
	return nil
}

// isNote reports whether lines[i] (i >= 1) is a note rather than a field.
func (e *Entry) isNote(i int) bool {
	_, _, ok := parseField(e.lines[i])
	return !ok
}

// Notes returns every note line (everything after the first line that is not
// a field), joined with "\n". ok is false if there are none. Notes that are
// mixed in among the fields are returned in order, without the fields.
func (e *Entry) Notes() (string, bool) {
	var notes []string
	for i := 1; i < len(e.lines); i++ {
		if e.isNote(i) {
			notes = append(notes, e.lines[i])
		}
	}
	if len(notes) == 0 {
		return "", false
	}
	return strings.Join(notes, "\n"), true
}

// SetNotes replaces all notes with text. The old note lines are removed,
// wherever they were, and the new ones go at the end, after the fields.
// Leading and trailing blank lines are dropped. Every line must be a note:
// a line that reads as a field ("key: value") would not come back out of
// Notes, so it is refused.
func (e *Entry) SetNotes(text string) error {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.Trim(text, "\n")
	if strings.TrimSpace(text) == "" {
		return errors.New("notes must not be empty")
	}
	if !utf8.ValidString(text) {
		return errors.New("notes must be valid UTF-8")
	}
	for _, r := range text {
		if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f {
			return errors.New("notes must not contain control characters")
		}
	}
	lines := strings.Split(text, "\n")
	for n, l := range lines {
		if k, _, ok := parseField(l); ok {
			return fmt.Errorf("notes line %d (%q) reads as the field %q; rephrase it or use `xpass set` for fields", n+1, l, k)
		}
	}
	e.RemoveNotes()
	if len(e.lines) == 0 {
		e.lines = []string{""}
	}
	e.lines = append(e.lines, lines...)
	return nil
}

// RemoveNotes deletes every note line and reports whether there were any.
func (e *Entry) RemoveNotes() bool {
	if len(e.lines) == 0 {
		return false
	}
	kept, removed := e.lines[:1], false
	for i := 1; i < len(e.lines); i++ {
		if e.isNote(i) {
			removed = true
			continue
		}
		kept = append(kept, e.lines[i])
	}
	e.lines = kept
	return removed
}

// ValidateKey checks a field key.
func ValidateKey(key string) error {
	if key == "" {
		return errors.New("field name must not be empty")
	}
	for i, r := range key {
		letter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		digit := r >= '0' && r <= '9'
		if i == 0 && !letter {
			return fmt.Errorf("field name %q must start with a letter", key)
		}
		if !letter && !digit && r != '_' && r != '-' {
			return fmt.Errorf("field name %q may only contain letters, digits, '_' and '-'", key)
		}
	}
	return nil
}

// ValidateValue checks a single-line field value. A value with a line break
// would inject extra lines (and so extra fields) into the entry.
func ValidateValue(value string) error {
	if value == "" {
		return errors.New("value must not be empty")
	}
	if !utf8.ValidString(value) {
		return errors.New("value must be valid UTF-8")
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return errors.New("value must be a single line without control characters")
		}
	}
	return nil
}
