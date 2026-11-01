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

// AgeBackend encrypts to age X25519 recipients and decrypts with an identity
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
	data, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, fmt.Errorf("age key file for profile %q not found at %s", profileName, keyPath)
		}
		return "", false, err
	}

	secret = strings.TrimSpace(string(data))
	if isWrapped(data) {
		if ask == nil {
			return "", true, errors.New("the key file is passphrase-protected but no way to ask for the passphrase was provided")
		}
		pass, err := ask(fmt.Sprintf("Passphrase for xpass profile '%s': ", profileName))
		if err != nil {
			return "", true, err
		}
		secret, err = unwrapIdentity(data, pass)
		clear(pass) // best effort: Go cannot guarantee no other copies exist
		if err != nil {
			return "", true, err
		}
		protected = true
	}
	return secret, protected, nil
}

// RecipientOf returns the public recipient (age1...) of a plaintext identity.
func RecipientOf(secret string) (string, error) {
	ids, err := age.ParseIdentities(strings.NewReader(secret))
	if err != nil {
		return "", fmt.Errorf("failed to parse age identity: %w", err)
	}
	for _, id := range ids {
		if x, ok := id.(*age.X25519Identity); ok {
			return x.Recipient().String(), nil
		}
	}
	return "", errors.New("the key file holds no X25519 identity")
}

// CreateAgeKey generates a new age identity, protects it with passphrase and
// writes it to keyPath, which must not exist yet. It returns the public
// recipient to encrypt to.
func CreateAgeKey(keyPath string, passphrase []byte) (string, error) {
	identity, err := age.GenerateX25519Identity()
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

	var parsedRecipients []age.Recipient
	for _, r := range recipients {
		pr, err := age.ParseX25519Recipient(r)
		if err != nil {
			return nil, err
		}
		parsedRecipients = append(parsedRecipients, pr)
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
