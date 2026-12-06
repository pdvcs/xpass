package invite

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pdvcs/xpass/internal/fsutil"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/scrypt"
)

// DirName is the folder inside the store's data directory that holds
// invites and the requests answering them. It syncs with the store.
const DirName = ".xpass-invites"

// ScryptN is the scrypt cost used to stretch a code. Tests lower it.
var ScryptN = 1 << 17

// Stretch turns a code into the secret that keys an invite. It is slow on
// purpose; keep the result rather than stretching again.
func Stretch(c Code) ([]byte, error) {
	return scrypt.Key(c[:], []byte("xpass invite v1"), ScryptN, 8, 1, 32)
}

// Keys are derived from a stretched code.
type Keys struct {
	ID       string // names the invite's files
	reqKey   []byte // encrypts the joiner's request
	storeKey []byte // authenticates the store an invite is for
}

// Derive returns the keys for a stretched code.
func Derive(secret []byte) (Keys, error) {
	if len(secret) != 32 {
		return Keys{}, errors.New("invalid invite secret")
	}
	expand := func(purpose string, n int) ([]byte, error) {
		out := make([]byte, n)
		_, err := io.ReadFull(hkdf.Expand(sha256.New, secret, []byte("xpass invite v1 "+purpose)), out)
		return out, err
	}
	id, err := expand("id", 16)
	if err != nil {
		return Keys{}, err
	}
	k := Keys{ID: hex.EncodeToString(id)}
	if k.reqKey, err = expand("request", 32); err != nil {
		return Keys{}, err
	}
	if k.storeKey, err = expand("store", 32); err != nil {
		return Keys{}, err
	}
	return k, nil
}

// Dir returns the invites folder of the store at dataDir.
func Dir(dataDir string) string { return filepath.Join(dataDir, DirName) }

func (k Keys) invitePath(dataDir string) string {
	return filepath.Join(Dir(dataDir), k.ID+".invite")
}

// Invite is what the inviting member leaves in the folder. It names nobody
// and holds no key; Tag proves to the joiner, once they can open the store,
// that the invite was made for that store by someone who knew the code.
type Invite struct {
	Version int    `json:"v"`
	Expires string `json:"expires"` // RFC 3339
	Tag     string `json:"tag"`
}

// ExpiresAt parses the expiry time.
func (inv Invite) ExpiresAt() (time.Time, error) { return time.Parse(time.RFC3339, inv.Expires) }

func (k Keys) tag(keyID, expires string) string {
	m := hmac.New(sha256.New, k.storeKey)
	fmt.Fprintf(m, "xpass invite tag v1\x00%s\x00%s", keyID, expires)
	return hex.EncodeToString(m.Sum(nil))
}

// WriteInvite leaves an invite for the store whose key has ID keyID.
func (k Keys) WriteInvite(dataDir, keyID string, expires time.Time) error {
	if err := os.MkdirAll(Dir(dataDir), 0700); err != nil {
		return err
	}
	e := expires.UTC().Format(time.RFC3339)
	data, err := json.Marshal(Invite{Version: 1, Expires: e, Tag: k.tag(keyID, e)})
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomicNew(k.invitePath(dataDir), data)
}

// ErrNoInvite means the folder holds no invite for the code: it was mistyped,
// the sync has not finished, or the invite was used or withdrawn.
var ErrNoInvite = errors.New("no invite for this code")

// ReadInvite reads the invite for these keys.
func (k Keys) ReadInvite(dataDir string) (Invite, error) {
	var inv Invite
	data, err := os.ReadFile(k.invitePath(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return inv, ErrNoInvite
	}
	if err != nil {
		return inv, err
	}
	if err := json.Unmarshal(data, &inv); err != nil || inv.Version != 1 {
		return inv, errors.New("the invite file is damaged or from a newer xpass")
	}
	return inv, nil
}

// Matches reports whether the invite was made for a store key with one of
// keyIDs (the current key, or an earlier one it replaced).
func (k Keys) Matches(inv Invite, keyIDs []string) bool {
	for _, id := range keyIDs {
		if hmac.Equal([]byte(inv.Tag), []byte(k.tag(id, inv.Expires))) {
			return true
		}
	}
	return false
}

type request struct {
	Recipient string `json:"recipient"`
}

func (k Keys) aead() (cipher.AEAD, error) {
	b, err := aes.NewCipher(k.reqKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (k Keys) requestAAD() []byte { return []byte("xpass invite request v1\x00" + k.ID) }

// WriteRequest answers the invite with the joiner's public key, encrypted
// so that only a holder of the code can read it. Each request gets its own
// file, so a second use of the code is visible. It returns the file's path.
func (k Keys) WriteRequest(dataDir, recipient string) (string, error) {
	aead, err := k.aead()
	if err != nil {
		return "", err
	}
	pt, err := json.Marshal(request{Recipient: recipient})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	suffix := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	data := aead.Seal(nonce, nonce, pt, k.requestAAD())
	path := filepath.Join(Dir(dataDir), k.ID+"."+hex.EncodeToString(suffix)+".request")
	if err := fsutil.WriteFileAtomicNew(path, data); err != nil {
		return "", err
	}
	return path, nil
}

// Requests returns the distinct public keys in the valid requests for this
// invite. Files that do not decrypt (not written by a holder of the code) are
// skipped.
func (k Keys) Requests(dataDir string) ([]string, error) {
	aead, err := k.aead()
	if err != nil {
		return nil, err
	}
	files, err := k.files(dataDir, ".request")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || len(data) < aead.NonceSize() {
			continue
		}
		pt, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], k.requestAAD())
		if err != nil {
			continue
		}
		var r request
		if json.Unmarshal(pt, &r) != nil || r.Recipient == "" {
			continue
		}
		if !slices.Contains(out, r.Recipient) {
			out = append(out, r.Recipient)
		}
	}
	return out, nil
}

// files lists this invite's files with the given suffix ("" for all).
func (k Keys) files(dataDir, suffix string) ([]string, error) {
	entries, err := os.ReadDir(Dir(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, k.ID+".") && strings.HasSuffix(n, suffix) {
			out = append(out, filepath.Join(Dir(dataDir), n))
		}
	}
	return out, nil
}

// Remove deletes the invite and every request for it.
func (k Keys) Remove(dataDir string) error {
	files, err := k.files(dataDir, "")
	if err != nil {
		return err
	}
	var first error
	for _, f := range files {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}
