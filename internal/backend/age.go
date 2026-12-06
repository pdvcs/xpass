package backend

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/pdvcs/xpass/internal/fsutil"
)

const (
	armorPrefix  = "-----BEGIN AGE ENCRYPTED FILE-----"
	binaryPrefix = "age-encryption.org/v1"

	// maxPlaintext bounds what Decrypt will read into memory.
	maxPlaintext = 16 << 20
)

// ErrRemoteUnavailable is returned by a RemoteDecrypter that cannot help (no
// agent running, expired, or it refused this process). The backend then falls
// back to decrypting locally, asking for the passphrase.
var ErrRemoteUnavailable = errors.New("remote decrypter unavailable")

// RemoteDecrypter decrypts on behalf of the backend, for example in an agent
// that already holds the unlocked identity.
type RemoteDecrypter interface {
	Decrypt(ciphertext []byte) ([]byte, error)
}

// PassphraseFunc asks the user for the passphrase protecting a key file. The
// backend does no terminal I/O itself.
type PassphraseFunc func(msg string) ([]byte, error)

// AgeBackend encrypts to age recipients (post-quantum age1pq1... keys, or
// legacy X25519 age1... keys for stores not yet migrated) and decrypts with an identity
// read from a key file. The key file holds either a passphrase-protected
// identity (the default, written by `xpass init`) or a plaintext identity as
// produced by age-keygen. The identity is loaded lazily, so commands that only
// encrypt never ask for the passphrase.
type AgeBackend struct {
	profileName string
	keyPath     string
	ask         PassphraseFunc
	identities  []age.Identity

	// Remote, if set, is tried first by Decrypt.
	Remote RemoteDecrypter
}

func NewAgeBackend(profileName, keyPath string, ask PassphraseFunc) *AgeBackend {
	return &AgeBackend{profileName: profileName, keyPath: keyPath, ask: ask}
}

// NewAgeBackendFromSecret returns a backend whose identity is already
// unlocked. It never asks for a passphrase.
func NewAgeBackendFromSecret(secret string) (*AgeBackend, error) {
	ids, err := age.ParseIdentities(strings.NewReader(secret))
	if err != nil {
		return nil, fmt.Errorf("failed to parse age identity: %w", err)
	}
	return &AgeBackend{identities: ids}, nil
}

// isWrapped reports whether key file contents are a passphrase-encrypted
// identity (armored or binary) rather than a plain age identity.
func isWrapped(data []byte) bool {
	return strings.HasPrefix(strings.TrimSpace(string(data)), armorPrefix) || strings.HasPrefix(string(data), binaryPrefix)
}

// KeyFileProtected reports whether the key file at keyPath is protected by a
// passphrase. It only looks at the file's header and decrypts nothing.
func KeyFileProtected(keyPath string) (bool, error) {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return false, err
	}
	return isWrapped(data), nil
}

// OpenKeyFile reads the age identity from keyPath, asking for the passphrase
// if the file is protected by one. It returns the plaintext identity (secret
// material: handle with care) and whether a passphrase was needed.
func OpenKeyFile(profileName, keyPath string, ask PassphraseFunc) (secret string, protected bool, err error) {
	secret, pass, protected, err := openKeyFile(profileName, keyPath, ask)
	clear(pass) // best effort: Go cannot guarantee no other copies exist
	return secret, protected, err
}

// openKeyFile is OpenKeyFile, but also returns the passphrase (nil for a plain
// key file) so that a caller can protect a rewritten key file with it. The
// caller must clear it.
func openKeyFile(profileName, keyPath string, ask PassphraseFunc) (secret string, pass []byte, protected bool, err error) {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, false, fmt.Errorf("age key file for profile %q not found at %s", profileName, keyPath)
		}
		return "", nil, false, err
	}

	if !isWrapped(data) {
		return strings.TrimSpace(string(data)), nil, false, nil
	}
	if ask == nil {
		return "", nil, true, errors.New("the key file is passphrase-protected but no way to ask for the passphrase was provided")
	}
	pass, err = ask(fmt.Sprintf("Passphrase for xpass profile '%s': ", profileName))
	if err != nil {
		return "", nil, true, err
	}
	secret, err = unwrapIdentity(data, pass)
	if err != nil {
		clear(pass)
		return "", nil, true, err
	}
	return secret, pass, true, nil
}

// RecipientsOf returns the public recipients of the identities in a plaintext
// identity: post-quantum ones (age1pq1...) and legacy X25519 ones (age1...).
// During a migration to post-quantum keys a key file holds one of each.
func RecipientsOf(secret string) (pq, legacy []string, err error) {
	ids, err := age.ParseIdentities(strings.NewReader(secret))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse age identity: %w", err)
	}
	for _, id := range ids {
		switch x := id.(type) {
		case *age.HybridIdentity:
			pq = append(pq, x.Recipient().String())
		case *age.X25519Identity:
			legacy = append(legacy, x.Recipient().String())
		}
	}
	if len(pq) == 0 && len(legacy) == 0 {
		return nil, nil, errors.New("the key file holds no age identity xpass can use")
	}
	return pq, legacy, nil
}

// CreateAgeKey generates a new post-quantum (ML-KEM-768 + X25519) age
// identity, protects it with passphrase and writes it to keyPath, which must
// not exist yet. It returns the public recipient (age1pq1...) to encrypt to.
func CreateAgeKey(keyPath string, passphrase []byte) (string, error) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", fmt.Errorf("failed to generate age key: %w", err)
	}
	wrapped, err := WrapIdentity(identity.String(), passphrase)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt age key: %w", err)
	}
	if err := fsutil.WriteNewFile(keyPath, []byte(wrapped)); err != nil {
		return "", fmt.Errorf("failed to save age key: %w", err)
	}
	return identity.Recipient().String(), nil
}

// WrapIdentity encrypts an age identity string with a passphrase (scrypt) and
// returns the armored result for storage in a key file.
func WrapIdentity(identity string, passphrase []byte) (string, error) {
	r, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(w, identity); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// RewrapKeyFile protects the key file at path with newPass instead of oldPass
// (oldPass is ignored for a plain key file, which becomes protected). The
// identity inside does not change, so nothing encrypted to it is affected.
// The new contents are checked before they atomically replace the file; on
// any error the file is left as it was.
func RewrapKeyFile(path string, oldPass, newPass []byte) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	secret := strings.TrimSpace(string(data))
	if isWrapped(data) {
		if secret, err = unwrapIdentity(data, oldPass); err != nil {
			return err
		}
	}
	if _, err := age.ParseIdentities(strings.NewReader(secret)); err != nil {
		return fmt.Errorf("%s holds no age identity: %w", path, err)
	}
	wrapped, err := WrapIdentity(secret, newPass)
	if err != nil {
		return fmt.Errorf("failed to encrypt the key: %w", err)
	}
	if check, err := unwrapIdentity([]byte(wrapped), newPass); err != nil || check != secret {
		return errors.New("the re-encrypted key file did not check out; nothing was changed")
	}
	return fsutil.WriteFileAtomic(path, []byte(wrapped))
}

// unwrapIdentity decrypts the contents of a passphrase-protected key file.
func unwrapIdentity(data []byte, passphrase []byte) (string, error) {
	id, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		return "", err
	}

	var src io.Reader
	if bytes.HasPrefix(data, []byte(armorPrefix)) {
		src = armor.NewReader(bytes.NewReader(data))
	} else {
		// Legacy files hold raw binary age data followed by exactly one
		// newline. Never TrimSpace here: the ciphertext can legitimately end
		// in a whitespace byte.
		src = bytes.NewReader(bytes.TrimSuffix(data, []byte("\n")))
	}

	r, err := age.Decrypt(src, id)
	if err != nil {
		return "", fmt.Errorf("incorrect passphrase or corrupted key file: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return "", fmt.Errorf("incorrect passphrase or corrupted key file: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// LoadedRecipients returns the public recipients of the identities this
// backend has already unlocked. ok is false when none are in memory (nothing
// has been decrypted here yet, or an agent did the decrypting), because
// getting them would mean asking for the passphrase.
func (b *AgeBackend) LoadedRecipients() (pq, legacy []string, ok bool) {
	for _, id := range b.identities {
		switch x := id.(type) {
		case *age.HybridIdentity:
			pq = append(pq, x.Recipient().String())
		case *age.X25519Identity:
			legacy = append(legacy, x.Recipient().String())
		}
	}
	return pq, legacy, len(pq)+len(legacy) > 0
}

func (b *AgeBackend) loadIdentities() error {
	if b.identities != nil {
		return nil
	}
	secret, _, err := OpenKeyFile(b.profileName, b.keyPath, b.ask)
	if err != nil {
		return err
	}
	ids, err := age.ParseIdentities(strings.NewReader(secret))
	if err != nil {
		return fmt.Errorf("failed to parse age identity from %s: %w", b.keyPath, err)
	}
	b.identities = ids
	return nil
}

func (b *AgeBackend) Encrypt(plaintext []byte, recipients []string) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("no recipients specified for age encryption")
	}

	parsedRecipients, err := ParseAgeRecipients(recipients)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	armorWriter := armor.NewWriter(&buf)

	w, err := age.Encrypt(armorWriter, parsedRecipients...)
	if err != nil {
		return nil, err
	}

	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := armorWriter.Close(); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

func (b *AgeBackend) Decrypt(ciphertext []byte) ([]byte, error) {
	if b.Remote != nil {
		pt, err := b.Remote.Decrypt(ciphertext)
		if err == nil {
			return pt, nil
		}
		if !errors.Is(err, ErrRemoteUnavailable) {
			return nil, err
		}
		// No usable agent: decrypt here, asking for the passphrase.
	}
	if err := b.loadIdentities(); err != nil {
		return nil, err
	}

	// Pick the format from the data, so a real error (such as "no identity
	// matched") is reported instead of a confusing one from the wrong parser.
	var src io.Reader = bytes.NewReader(ciphertext)
	if bytes.HasPrefix(bytes.TrimSpace(ciphertext), []byte(armorPrefix)) {
		src = armor.NewReader(src)
	}
	r, err := age.Decrypt(src, b.identities...)
	if err != nil {
		return nil, err
	}

	out, err := io.ReadAll(io.LimitReader(r, maxPlaintext))
	if err != nil {
		return nil, err
	}
	return out, nil
}
