package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// keyPayloadV2 marks a key file payload that carries the member list:
//
//	0x02 || master (32 bytes) || JSON body
//
// Version 1 payloads (0x01 || master) are still read; they have no list.
// Filenames and entry envelopes are unaffected by this version.
const keyPayloadV2 byte = 2

// maxPrevKeys bounds how many earlier store keys a key file carries.
const maxPrevKeys = 8

// Member is one recipient of the store, as recorded inside the key file.
type Member struct {
	Recipient string `json:"recipient"`
	Name      string `json:"name,omitempty"`
	Added     string `json:"added,omitempty"` // RFC 3339, informational
}

// KeyInfo describes a key file that was just decrypted, for the callback set
// with SetKeyCheck. Everything in it comes from the encrypted payload, so only
// someone holding the store key (or, for a rotation, the previous one) can
// have written it.
type KeyInfo struct {
	ID string
	// PrevIDs are the IDs of earlier store keys this key file carries. A key
	// file whose PrevIDs include the ID a computer has on record was written
	// by someone who held that key, so it is a genuine rotation.
	PrevIDs []string
	// Gen counts membership changes; it only goes up.
	Gen     uint64
	Members []Member
	// Legacy is true for a version 1 key file, which has no member list.
	Legacy bool
}

// Recipients returns the members' recipients in order.
func (k KeyInfo) Recipients() []string { return memberRecipients(k.Members) }

func memberRecipients(ms []Member) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Recipient
	}
	return out
}

type keyBody struct {
	Gen     uint64   `json:"gen"`
	Members []Member `json:"members"`
	Prev    [][]byte `json:"prev,omitempty"`
}

// keyPayload is a decoded key file payload.
type keyPayload struct {
	master []byte
	body   keyBody
	legacy bool
}

func encodeKeyPayload(master []byte, body keyBody) ([]byte, error) {
	j, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(master)+len(j))
	out = append(out, keyPayloadV2)
	out = append(out, master...)
	return append(out, j...), nil
}

func decodeKeyPayload(payload []byte) (*keyPayload, error) {
	switch {
	case len(payload) == masterLen:
		return nil, errors.New("this store uses an older, incompatible xpass format; create a new store with `xpass init`")
	case len(payload) == 1+masterLen && payload[0] == formatVersion:
		return &keyPayload{master: append([]byte(nil), payload[1:]...), legacy: true}, nil
	case len(payload) > 1+masterLen && payload[0] == keyPayloadV2:
		var body keyBody
		if err := json.Unmarshal(payload[1+masterLen:], &body); err != nil {
			return nil, fmt.Errorf("the store key file is damaged: %w", err)
		}
		if len(body.Members) == 0 {
			return nil, errors.New("the store key file lists no members")
		}
		for _, p := range body.Prev {
			if len(p) != masterLen {
				return nil, errors.New("the store key file is damaged: bad previous key")
			}
		}
		return &keyPayload{master: append([]byte(nil), payload[1:1+masterLen]...), body: body}, nil
	}
	return nil, errors.New("unsupported store format; was it created by a newer xpass?")
}

// nextMembers builds the member list for recipients, keeping the names and
// dates already recorded and naming new members from names.
func nextMembers(cur []Member, recipients []string, names map[string]string, now time.Time) []Member {
	out := make([]Member, 0, len(recipients))
	for _, r := range recipients {
		i := slices.IndexFunc(cur, func(m Member) bool { return m.Recipient == r })
		m := Member{Recipient: r, Added: now.UTC().Format(time.RFC3339)}
		if i >= 0 {
			m = cur[i]
		}
		if n := names[r]; n != "" {
			m.Name = n
		}
		out = append(out, m)
	}
	return out
}

func (s *Store) keyInfo(k *keys, p *keyPayload) (KeyInfo, error) {
	info := KeyInfo{ID: k.id, Gen: p.body.Gen, Members: p.body.Members, Legacy: p.legacy}
	for _, prev := range p.body.Prev {
		pk, err := deriveKeys(prev)
		if err != nil {
			return KeyInfo{}, err
		}
		info.PrevIDs = append(info.PrevIDs, pk.id)
	}
	return info, nil
}

// Members returns the member list from the key file; nil for a version 1
// store. The key must be loaded.
func (s *Store) Members() []Member { return slices.Clone(s.body.Members) }

// Gen returns the key file's membership generation (0 for a version 1 store).
func (s *Store) Gen() uint64 { return s.body.Gen }

// Legacy reports whether the key file is version 1 (no member list). The key
// must be loaded.
func (s *Store) Legacy() bool { return s.legacy }

// Recipients returns who entries are encrypted to: the member list of a
// version 2 store, else the recipients the store was opened with.
func (s *Store) Recipients() []string { return slices.Clone(s.recipients) }
