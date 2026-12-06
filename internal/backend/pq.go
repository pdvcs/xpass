package backend

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/pdvcs/xpass/internal/fsutil"
)

// pqPrefix starts every post-quantum (ML-KEM-768 + X25519) age recipient.
const pqPrefix = "age1pq1"

// IsPQRecipient reports whether r looks like a post-quantum age recipient. It
// does not validate it; ParseAgeRecipient does.
func IsPQRecipient(r string) bool { return strings.HasPrefix(r, pqPrefix) }

// AllPQ reports whether every recipient is post-quantum (and there is one).
func AllPQ(recipients []string) bool {
	for _, r := range recipients {
		if !IsPQRecipient(r) {
			return false
		}
	}
	return len(recipients) > 0
}

// ParseAgeRecipient parses a post-quantum (age1pq1...) or legacy X25519
// (age1...) recipient.
func ParseAgeRecipient(s string) (r age.Recipient, pq bool, err error) {
	if IsPQRecipient(s) {
		r, err := age.ParseHybridRecipient(s)
		if err != nil {
			return nil, true, err
		}
		return r, true, nil
	}
	// Legacy stores keep working until they are moved with `xpass pq switch`.
	x, err := age.ParseX25519Recipient(s) //nolint:staticcheck // legacy X25519 stores, until migrated
	if err != nil {
		return nil, false, err
	}
	return x, false, nil
}

// ParseAgeRecipients parses a recipient list for encryption. age refuses to
// mix post-quantum and X25519 recipients in one file; this reports it before
// age does, with advice.
func ParseAgeRecipients(recipients []string) ([]age.Recipient, error) {
	var out []age.Recipient
	var npq int
	for _, s := range recipients {
		r, pq, err := ParseAgeRecipient(s)
		if err != nil {
			return nil, err
		}
		if pq {
			npq++
		}
		out = append(out, r)
	}
	if npq != 0 && npq != len(out) {
		return nil, errors.New("cannot mix post-quantum (age1pq1...) and X25519 (age1...) recipients; every recipient needs a post-quantum key (see `xpass pq status`)")
	}
	return out, nil
}

// PendingKeyPath is where `xpass pq keygen` keeps the new post-quantum
// identity on its own until the store has been switched to it.
func PendingKeyPath(keyPath string) string {
	return strings.TrimSuffix(keyPath, ".txt") + ".pq-pending.txt"
}

// RetiredKeyPath is where the key file is kept as it was before the move to a
// post-quantum key, to read old backups of the store.
func RetiredKeyPath(keyPath string) string {
	return strings.TrimSuffix(keyPath, ".txt") + ".x25519-retired.txt"
}

// AddHybridIdentity prepares a key file for the move to post-quantum keys.
// If the key file already holds a post-quantum identity, nothing changes.
// Otherwise it generates one and, in this order:
//
//  1. copies the key file unchanged to RetiredKeyPath;
//  2. writes the new identity alone to PendingKeyPath;
//  3. atomically replaces the key file with one holding both identities.
//
// Each file is protected by the key file's passphrase (or left plain, like the
// key file). With both identities the key file reads the store before and
// after it is switched, so the switch needs no change here; FinalizeHybrid
// then drops the old identity. A rerun after an interruption at any point is
// safe: the new key is only made active (and its public key shown) in step 3.
//
// It returns the post-quantum recipient, the unlocked identities now in the
// key file (secret material), and whether a new identity was created.
func AddHybridIdentity(profileName, keyPath string, ask PassphraseFunc) (recipient, secret string, created bool, err error) {
	orig, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", false, fmt.Errorf("age key file for profile %q not found at %s", profileName, keyPath)
		}
		return "", "", false, err
	}
	secret, pass, protected, err := openKeyFile(profileName, keyPath, ask)
	defer clear(pass)
	if err != nil {
		return "", "", false, err
	}
	pq, _, err := RecipientsOf(secret)
	if err != nil {
		return "", "", false, err
	}
	if len(pq) > 0 {
		return pq[0], secret, false, nil
	}

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", "", false, fmt.Errorf("failed to generate a post-quantum key: %w", err)
	}
	protect := func(s string) ([]byte, error) {
		if !protected {
			return []byte(s + "\n"), nil
		}
		w, err := WrapIdentity(s, pass)
		return []byte(w), err
	}

	retired := RetiredKeyPath(keyPath)
	if err := fsutil.WriteNewFile(retired, orig); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return "", "", false, fmt.Errorf("failed to keep a copy of the old key: %w", err)
		}
		// Left by an interrupted run; fine if it is this same key file.
		if prev, rerr := os.ReadFile(retired); rerr != nil || !bytes.Equal(prev, orig) {
			return "", "", false, fmt.Errorf("%s already exists and differs from the current key file; move it away first", retired)
		}
	}

	pending, err := protect(id.String())
	if err != nil {
		return "", "", false, fmt.Errorf("failed to encrypt the post-quantum key: %w", err)
	}
	// A pending file left by an interrupted run was never active, so it can
	// be replaced.
	if err := fsutil.WriteFileAtomic(PendingKeyPath(keyPath), pending); err != nil {
		return "", "", false, fmt.Errorf("failed to save the post-quantum key: %w", err)
	}

	both := strings.TrimRight(secret, "\n") + "\n" + id.String()
	combined, err := protect(both)
	if err != nil {
		return "", "", false, fmt.Errorf("failed to encrypt the key file: %w", err)
	}
	if err := fsutil.WriteFileAtomic(keyPath, combined); err != nil {
		return "", "", false, fmt.Errorf("failed to update the key file: %w", err)
	}
	return id.Recipient().String(), both, true, nil
}

// PendingExists reports whether AddHybridIdentity has prepared a post-quantum
// key that FinalizeHybrid has not yet made the only key.
func PendingExists(keyPath string) bool {
	_, err := os.Stat(PendingKeyPath(keyPath))
	return err == nil
}

// FinalizeHybrid makes the post-quantum identity prepared by
// AddHybridIdentity the only identity in the key file, once the store no
// longer needs the old one. It reports whether there was anything to do.
func FinalizeHybrid(keyPath string) (bool, error) {
	pending := PendingKeyPath(keyPath)
	if _, err := os.Stat(pending); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := os.Rename(pending, keyPath); err != nil {
		return false, fmt.Errorf("failed to replace the key file with the post-quantum key: %w", err)
	}
	return true, nil
}

// RecipientKinds reads the header of an age file (armored or binary) and
// counts its recipient stanzas: post-quantum (mlkem768x25519) and X25519. It
// decrypts nothing.
func RecipientKinds(ciphertext []byte) (pq, x25519, other int, err error) {
	var src io.Reader = bytes.NewReader(ciphertext)
	if bytes.HasPrefix(bytes.TrimSpace(ciphertext), []byte(armorPrefix)) {
		src = armor.NewReader(bytes.NewReader(bytes.TrimSpace(ciphertext)))
	}
	hdr, err := age.ExtractHeader(src)
	if err != nil {
		return 0, 0, 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(hdr))
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "-> ")
		if !ok {
			continue
		}
		typ, _, _ := strings.Cut(rest, " ")
		switch typ {
		case "mlkem768x25519":
			pq++
		case "X25519":
			x25519++
		default:
			other++
		}
	}
	return pq, x25519, other, sc.Err()
}
