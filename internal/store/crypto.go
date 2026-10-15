package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// formatVersion is stored in the key file payload, in every filename and in
// every entry payload. Bump it for any incompatible change.
const formatVersion byte = 1

const (
	masterLen = 32
	nonceLen  = 12
	macLen    = sha256.Size
)

// keys holds the subkeys derived from the store's master key. Each subkey is
// used for exactly one purpose.
type keys struct {
	nameKey  []byte // AES-256-GCM key for filenames
	nonceKey []byte // HMAC key deriving the deterministic filename nonce
	macKey   []byte // HMAC key authenticating entry contents
	id       string // public fingerprint, safe to store in local config
}

func deriveKeys(master []byte) (*keys, error) {
	if len(master) != masterLen {
		return nil, fmt.Errorf("invalid master key length: %d", len(master))
	}
	expand := func(purpose string, n int) ([]byte, error) {
		out := make([]byte, n)
		r := hkdf.Expand(sha256.New, master, []byte("xpass v1 "+purpose))
		if _, err := io.ReadFull(r, out); err != nil {
			return nil, err
		}
		return out, nil
	}
	k := &keys{}
	var err error
	if k.nameKey, err = expand("filename aead", 32); err != nil {
		return nil, err
	}
	if k.nonceKey, err = expand("filename nonce", 32); err != nil {
		return nil, err
	}
	if k.macKey, err = expand("entry mac", 32); err != nil {
		return nil, err
	}
	id, err := expand("key id", 16)
	if err != nil {
		return nil, err
	}
	k.id = hex.EncodeToString(id)
	return k, nil
}

func (k *keys) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.nameKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptName turns a logical path into a filename:
// base32(version || nonce || AES-GCM(nameKey, nonce, path)).
// The nonce is an HMAC of the path, so the mapping is deterministic.
func (k *keys) encryptName(logicalPath string) (string, error) {
	aead, err := k.gcm()
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, k.nonceKey)
	h.Write([]byte(logicalPath))
	nonce := h.Sum(nil)[:nonceLen]

	out := make([]byte, 0, 1+nonceLen+len(logicalPath)+aead.Overhead())
	out = append(out, formatVersion)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, []byte(logicalPath), []byte{formatVersion})
	return encoding.EncodeToString(out), nil
}

func (k *keys) decryptName(filename string) (string, error) {
	raw, err := encoding.DecodeString(filename)
	if err != nil {
		return "", err
	}
	aead, err := k.gcm()
	if err != nil {
		return "", err
	}
	if len(raw) < 1+nonceLen+aead.Overhead() {
		return "", errors.New("filename too short")
	}
	if raw[0] != formatVersion {
		return "", fmt.Errorf("unsupported filename version %d", raw[0])
	}
	nonce := raw[1 : 1+nonceLen]
	pt, err := aead.Open(nil, nonce, raw[1+nonceLen:], []byte{formatVersion})
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// Entry envelope versions. Version 1 (no counter) is still read, as counter 0;
// everything is written as version 2.
const (
	entryVersionLegacy byte = 1
	entryVersion       byte = 2
)

const counterLen = 8

// entryMAC authenticates data together with the logical path and, from
// version 2, a counter, so a payload cannot be moved to another path, forged
// by someone who only has the (public) recipient key, or have its counter
// changed. Version 1 MACs use a different domain string.
func (k *keys) entryMAC(version byte, logicalPath string, counter uint64, data []byte) []byte {
	h := hmac.New(sha256.New, k.macKey)
	if version == entryVersionLegacy {
		h.Write([]byte("xpass-entry-v1\x00"))
	} else {
		h.Write([]byte("xpass-entry-v2\x00"))
	}
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(logicalPath)))
	h.Write(l[:])
	h.Write([]byte(logicalPath))
	if version != entryVersionLegacy {
		binary.BigEndian.PutUint64(l[:], counter)
		h.Write(l[:])
	}
	h.Write(data)
	return h.Sum(nil)
}

// sealEntry builds the plaintext handed to the backend:
// version || counter || mac || data.
func (k *keys) sealEntry(logicalPath string, counter uint64, data []byte) []byte {
	out := make([]byte, 0, 1+counterLen+macLen+len(data))
	out = append(out, entryVersion)
	out = binary.BigEndian.AppendUint64(out, counter)
	out = append(out, k.entryMAC(entryVersion, logicalPath, counter, data)...)
	return append(out, data...)
}

// openEntry verifies an entry for logicalPath and returns its data and counter.
func (k *keys) openEntry(logicalPath string, sealed []byte) (data []byte, counter uint64, err error) {
	if len(sealed) < 1 {
		return nil, 0, ErrIntegrity
	}
	switch sealed[0] {
	case entryVersionLegacy:
		if len(sealed) < 1+macLen {
			return nil, 0, ErrIntegrity
		}
		mac, data := sealed[1:1+macLen], sealed[1+macLen:]
		if !hmac.Equal(mac, k.entryMAC(entryVersionLegacy, logicalPath, 0, data)) {
			return nil, 0, ErrIntegrity
		}
		return data, 0, nil
	case entryVersion:
		if len(sealed) < 1+counterLen+macLen {
			return nil, 0, ErrIntegrity
		}
		counter = binary.BigEndian.Uint64(sealed[1 : 1+counterLen])
		mac, data := sealed[1+counterLen:1+counterLen+macLen], sealed[1+counterLen+macLen:]
		if !hmac.Equal(mac, k.entryMAC(entryVersion, logicalPath, counter, data)) {
			return nil, 0, ErrIntegrity
		}
		return data, counter, nil
	}
	return nil, 0, ErrIntegrity
}
