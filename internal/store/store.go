package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/fsutil"
	"github.com/pdvcs/xpass/internal/marks"
)

var (
	// ErrNotFound is returned when a logical path has no entry.
	ErrNotFound = errors.New("entry not found")
	// ErrIntegrity is returned when an entry does not authenticate for its path.
	ErrIntegrity = errors.New("entry failed its integrity check: it was modified, moved, or not written by this store")
	// ErrRollback is matched (errors.Is) by the error returned when an entry is
	// older than the newest version this machine has seen, or has reappeared
	// after being deleted.
	ErrRollback = errors.New("entry rolled back")
	// ErrConflict is returned by SetIf when the entry changed since it was read.
	ErrConflict = errors.New("the entry was changed by someone else in the meantime")
)

// RollbackError describes a rejected old version of an entry.
type RollbackError struct {
	Path    string
	Counter uint64 // of the file found
	Seen    uint64 // newest counter seen on this machine
	Deleted bool   // the entry was seen to be deleted at Seen
}

func (e *RollbackError) Is(target error) bool { return target == ErrRollback }

func (e *RollbackError) Error() string {
	what := fmt.Sprintf("this version (%d) is older than the newest this machine has seen (%d)", e.Counter, e.Seen)
	if e.Deleted {
		what = fmt.Sprintf("this version (%d) was deleted when last seen, and a copy of it has reappeared", e.Counter)
	}
	return fmt.Sprintf("%s: %s. It may have been put back by someone with access to the store folder. If that is expected (for example you restored a backup), run `xpass trust-current %s`", e.Path, what, e.Path)
}

// Marks remembers the newest version of each entry seen on this machine.
// internal/marks provides the file-backed implementation.
type Marks interface {
	Bind(keyID string) error
	Get(name string) (marks.Mark, bool)
	All() map[string]marks.Mark
	Observe(name string, counter uint64) error
	Tombstone(name string, counter uint64) error
	Trust(name string, counter uint64) error
	Rebase(keyID string, m map[string]marks.Mark) error
}

// LockTimeout bounds how long a command waits for another xpass process.
var LockTimeout = 30 * time.Second

const (
	lockFilename      = ".xpass.lock"       // shared by normal commands, exclusive for maintenance
	writeLockFilename = ".xpass.write.lock" // held briefly around each write
)

const (
	keyFilename = ".xpass_key.enc"
	objectsDir  = "objects"

	// maxPathBytes keeps the encrypted filename under the 255-byte limit of
	// common filesystems: base32(1+12+len+16) must be <= 255.
	maxPathBytes = 128
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

type Store struct {
	backend     backend.Backend
	dataDir     string
	keys        *keys
	master      []byte // kept so the key file can be re-encrypted
	recipients  []string
	body        keyBody // member list and earlier keys (zero for a version 1 store)
	legacy      bool    // the key file is version 1
	onKeyLoaded func(KeyInfo) error
	lock        *fsutil.Lock
	marks       Marks             // nil: no rollback protection
	names       map[string]string // member names for Init

	// OnWait, if set, is called when a lock is not immediately available.
	OnWait func()
}

// SetNames labels the members that Init records, by recipient.
func (s *Store) SetNames(names map[string]string) { s.names = names }

func NewStore(b backend.Backend, dataDir string, recipients []string) *Store {
	return &Store{
		backend:    b,
		dataDir:    dataDir,
		recipients: recipients,
	}
}

// Lock takes the store lock: shared for normal commands (any number may run at
// once), exclusive for maintenance such as re-encryption, which must not run
// alongside anything else. A store directory that does not exist yet is not
// locked.
func (s *Store) Lock(exclusive bool) error {
	if s.lock != nil {
		return errors.New("store is already locked by this process")
	}
	if _, err := os.Stat(s.dataDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	l, err := fsutil.AcquireLock(filepath.Join(s.dataDir, lockFilename), exclusive, LockTimeout, s.OnWait)
	if err != nil {
		if errors.Is(err, fsutil.ErrLockTimeout) {
			return fmt.Errorf("another xpass process is using this store (an edit session or a key change?): %w", err)
		}
		return err
	}
	s.lock = l
	return nil
}

// Unlock releases the lock taken by Lock.
func (s *Store) Unlock() {
	s.lock.Release()
	s.lock = nil
}

// withWriteLock serialises writes between processes so that a compare-and-
// swap in SetIf is atomic. Under the exclusive store lock nobody else runs.
func (s *Store) withWriteLock(fn func() error) error {
	if s.lock.Exclusive() {
		return fn()
	}
	l, err := fsutil.AcquireLock(filepath.Join(s.dataDir, writeLockFilename), true, LockTimeout, s.OnWait)
	if err != nil {
		return err
	}
	defer l.Release()
	return fn()
}

// SetMarks turns on rollback protection using m. Call it before the store is
// used.
func (s *Store) SetMarks(m Marks) { s.marks = m }

// SetKeyCheck registers a callback run once the store key has been decrypted,
// before it is used. Callers use it to compare the key's ID with a copy kept
// outside the (possibly synced) data directory, so a swapped key file is noticed.
//
// The callback receives the member list too, so it can follow membership
// changes made on other computers.
func (s *Store) SetKeyCheck(fn func(KeyInfo) error) { s.onKeyLoaded = fn }

// KeyID returns the public fingerprint of the store key. The key must be loaded.
func (s *Store) KeyID() string {
	if s.keys == nil {
		return ""
	}
	return s.keys.id
}

// IsInitialized reports whether dataDir already holds a store.
// KeyFile returns the path of the store's encrypted key file (.xpass_key.enc).
func KeyFile(dataDir string) string { return filepath.Join(dataDir, keyFilename) }

func IsInitialized(dataDir string) bool {
	_, err := os.Stat(filepath.Join(dataDir, keyFilename))
	return err == nil
}

// ValidatePath checks a logical path such as "shopping/merchant".
func ValidatePath(p string) error {
	if p == "" {
		return errors.New("path must not be empty")
	}
	if len(p) > maxPathBytes {
		return fmt.Errorf("path is too long (%d bytes, max %d)", len(p), maxPathBytes)
	}
	if !utf8.ValidString(p) {
		return errors.New("path must be valid UTF-8")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return errors.New("path must not contain control characters")
		}
	}
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "":
			return errors.New("path must not start or end with '/' or contain '//'")
		case ".", "..":
			return fmt.Errorf("path must not contain a %q segment", seg)
		}
	}
	return nil
}

// Init creates the data directory and a new store key.
func (s *Store) Init() error {
	if IsInitialized(s.dataDir) {
		return errors.New("store is already initialized")
	}
	if err := os.MkdirAll(filepath.Join(s.dataDir, objectsDir), 0700); err != nil {
		return err
	}

	master := make([]byte, masterLen)
	if _, err := io.ReadFull(rand.Reader, master); err != nil {
		return err
	}
	k, err := deriveKeys(master)
	if err != nil {
		return err
	}

	body := keyBody{Gen: 1, Members: nextMembers(nil, s.recipients, s.names, time.Now())}
	payload, err := encodeKeyPayload(master, body)
	if err != nil {
		return err
	}
	encrypted, err := s.backend.Encrypt(payload, s.recipients)
	if err != nil {
		return fmt.Errorf("failed to encrypt store key: %w", err)
	}
	// Create-only, so two racing inits cannot replace each other's key.
	if err := fsutil.WriteFileAtomicNew(filepath.Join(s.dataDir, keyFilename), encrypted); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return errors.New("store is already initialized")
		}
		return err
	}

	s.keys, s.master, s.body, s.legacy = k, master, body, false
	if s.marks != nil {
		return s.marks.Bind(k.id)
	}
	return nil
}

// Load decrypts the store key from disk.
func (s *Store) Load() error {
	if s.keys != nil {
		return nil
	}
	encrypted, err := os.ReadFile(filepath.Join(s.dataDir, keyFilename))
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("store not initialized")
		}
		return err
	}

	payload, err := s.backend.Decrypt(encrypted)
	if err != nil {
		return fmt.Errorf("failed to decrypt store key: %w", err)
	}
	kp, err := decodeKeyPayload(payload)
	clear(payload)
	if err != nil {
		return err
	}

	k, err := deriveKeys(kp.master)
	if err != nil {
		return err
	}
	if s.onKeyLoaded != nil {
		info, err := s.keyInfo(k, kp)
		if err != nil {
			return err
		}
		if err := s.onKeyLoaded(info); err != nil {
			return err
		}
	}
	if s.marks != nil {
		if err := s.marks.Bind(k.id); err != nil {
			return err
		}
	}
	s.keys, s.master, s.body, s.legacy = k, kp.master, kp.body, kp.legacy
	if !kp.legacy {
		// The member list in the key file is authoritative.
		s.recipients = memberRecipients(kp.body.Members)
	}
	return nil
}

// objectPath loads the key, validates the logical path and returns the file
// that holds its entry.
func (s *Store) objectPath(logicalPath string) (string, error) {
	if err := ValidatePath(logicalPath); err != nil {
		return "", err
	}
	if err := s.Load(); err != nil {
		return "", err
	}
	name, err := s.keys.encryptName(logicalPath)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.dataDir, objectsDir, name), nil
}

// Set stores data under logicalPath, replacing any existing entry.
func (s *Store) Set(logicalPath string, data []byte) error {
	return s.set(logicalPath, data, nil)
}

// SetIf stores data only if the entry is still at the given version (see
// Version); otherwise it returns ErrConflict. A version of "" means "the entry
// must not exist yet". Use it for read-modify-write so concurrent changes are
// not silently overwritten.
func (s *Store) SetIf(logicalPath string, data []byte, version string) error {
	return s.set(logicalPath, data, &version)
}

// Version returns an opaque token for the current state of an entry, or "" if
// there is no entry. It changes whenever the entry is rewritten.
func (s *Store) Version(logicalPath string) (string, error) {
	p, err := s.objectPath(logicalPath)
	if err != nil {
		return "", err
	}
	return fileVersion(p)
}

func fileVersion(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// nextCounter returns the counter for a new version of an entry: one more
// than the highest of what this machine has seen and what is stored now, so a
// write on one device is never numbered below an earlier write on another.
func (s *Store) nextCounter(name, logicalPath string, current []byte) uint64 {
	var c uint64
	if s.marks != nil {
		if m, ok := s.marks.Get(name); ok {
			c = m.Counter
		}
	}
	if current != nil {
		// An unreadable or forged current file just does not count.
		if sealed, err := s.backend.Decrypt(current); err == nil {
			if _, cc, err := s.keys.openEntry(logicalPath, sealed); err == nil && cc > c {
				c = cc
			}
		}
	}
	return c + 1
}

func readIfExists(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func hashOf(b []byte) string {
	if b == nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Store) set(logicalPath string, data []byte, expect *string) error {
	outPath, err := s.objectPath(logicalPath)
	if err != nil {
		return err
	}
	name := filepath.Base(outPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0700); err != nil {
		return err
	}

	// Read the current file, build the new one from it, then write only if the
	// file is still what was read. If another process got in between, start
	// over with what it wrote.
	for attempt := 0; attempt < 8; attempt++ {
		current, err := readIfExists(outPath)
		if err != nil {
			return err
		}
		version := hashOf(current)
		if expect != nil && version != *expect {
			return ErrConflict
		}

		next := s.nextCounter(name, logicalPath, current)
		encrypted, err := s.backend.Encrypt(s.keys.sealEntry(logicalPath, next, data), s.recipients)
		if err != nil {
			return err
		}

		changed := false
		err = s.withWriteLock(func() error {
			now, err := fileVersion(outPath)
			if err != nil {
				return err
			}
			if now != version {
				changed = true
				return nil
			}
			return fsutil.WriteFileAtomic(outPath, encrypted)
		})
		if err != nil {
			return err
		}
		if !changed {
			if s.marks != nil {
				return s.marks.Observe(name, next)
			}
			return nil
		}
	}
	return errors.New("the entry is being changed too often by other processes; try again")
}

// Exists reports whether an entry is stored under logicalPath.
func (s *Store) Exists(logicalPath string) (bool, error) {
	p, err := s.objectPath(logicalPath)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (s *Store) Get(logicalPath string) ([]byte, error) {
	data, _, err := s.getEntry(logicalPath)
	return data, err
}

// getEntry reads, decrypts and verifies an entry, and checks it against what
// this machine has seen before.
func (s *Store) getEntry(logicalPath string) (data []byte, counter uint64, err error) {
	inPath, err := s.objectPath(logicalPath)
	if err != nil {
		return nil, 0, err
	}
	encrypted, err := os.ReadFile(inPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	sealed, err := s.backend.Decrypt(encrypted)
	if err != nil {
		return nil, 0, err
	}
	data, counter, err = s.keys.openEntry(logicalPath, sealed)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", logicalPath, err)
	}
	if err := s.checkMark(filepath.Base(inPath), logicalPath, counter); err != nil {
		return nil, 0, err
	}
	return data, counter, nil
}

// checkMark rejects an entry that is older than what this machine has seen,
// and records newer ones.
func (s *Store) checkMark(name, logicalPath string, counter uint64) error {
	if s.marks == nil {
		return nil
	}
	m, seen := s.marks.Get(name)
	switch {
	case !seen:
		return s.marks.Observe(name, counter)
	case counter < m.Counter, counter == m.Counter && m.Deleted:
		return &RollbackError{Path: logicalPath, Counter: counter, Seen: m.Counter, Deleted: m.Deleted && counter == m.Counter}
	case counter > m.Counter:
		return s.marks.Observe(name, counter)
	}
	return nil
}

// TrustCurrent makes this machine accept the entry as it is stored now, even
// if that is older than a version seen before.
func (s *Store) TrustCurrent(logicalPath string) error {
	inPath, err := s.objectPath(logicalPath)
	if err != nil {
		return err
	}
	encrypted, err := os.ReadFile(inPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	sealed, err := s.backend.Decrypt(encrypted)
	if err != nil {
		return err
	}
	_, counter, err := s.keys.openEntry(logicalPath, sealed)
	if err != nil {
		return fmt.Errorf("%s: %w", logicalPath, err) // only authentic entries can be trusted
	}
	if s.marks == nil {
		return nil
	}
	return s.marks.Trust(filepath.Base(inPath), counter)
}

// ReportMissing returns the paths of entries that this machine has seen but
// that are no longer in the store (deleted on another device, or removed by
// someone with access to the folder), and records them as deleted so they are
// reported only once and cannot silently reappear.
func (s *Store) ReportMissing() ([]string, error) {
	if s.marks == nil {
		return nil, nil
	}
	if err := s.Load(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(s.dataDir, objectsDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	present := make(map[string]bool, len(entries))
	for _, e := range entries {
		present[e.Name()] = true
	}

	var missing []string
	for name, m := range s.marks.All() {
		if m.Deleted || present[name] {
			continue
		}
		path, err := s.keys.decryptName(name)
		if err != nil {
			path = name
		}
		missing = append(missing, path)
		if err := s.marks.Tombstone(name, m.Counter); err != nil {
			return nil, err
		}
	}
	sort.Strings(missing)
	return missing, nil
}

func (s *Store) Delete(logicalPath string) error {
	p, err := s.objectPath(logicalPath)
	if err != nil {
		return err
	}
	name := filepath.Base(p)

	// Learn which version is being deleted, so that a copy of it cannot be put
	// back later without being noticed. A file that cannot be read still goes.
	var counter uint64
	if b, err := readIfExists(p); err == nil && b != nil {
		if sealed, err := s.backend.Decrypt(b); err == nil {
			_, counter, _ = s.keys.openEntry(logicalPath, sealed)
		}
	}

	err = s.withWriteLock(func() error {
		if err := os.Remove(p); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return ErrNotFound
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if s.marks != nil {
		return s.marks.Tombstone(name, counter)
	}
	return nil
}

// List returns the logical paths of all entries. Files in the objects
// directory whose names cannot be decrypted (corrupt, foreign or planted) are
// returned separately so callers can warn about them.
func (s *Store) List() (paths []string, unreadable []string, err error) {
	if err := s.Load(); err != nil {
		return nil, nil, err
	}

	entries, err := os.ReadDir(filepath.Join(s.dataDir, objectsDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}

	for _, entry := range entries {
		// Skip directories and in-flight temp files from atomic writes.
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		p, err := s.keys.decryptName(entry.Name())
		if err != nil {
			unreadable = append(unreadable, entry.Name())
			continue
		}
		paths = append(paths, p)
	}
	return paths, unreadable, nil
}

// CountObjects returns how many files the store at dataDir holds in its
// objects directory, without decrypting anything. In-flight temp files are
// not counted. A store with no objects directory has none.
func CountObjects(dataDir string) (int, error) {
	entries, err := os.ReadDir(filepath.Join(dataDir, objectsDir))
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		n++
	}
	return n, nil
}

// RemoveObject deletes a file from the objects directory whose name cannot be
// decrypted (as reported by List), such as a leftover from an interrupted key
// rotation. It refuses to delete anything that is a readable entry.
func (s *Store) RemoveObject(name string) error {
	if err := s.Load(); err != nil {
		return err
	}
	if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid object name %q", name)
	}
	if _, err := s.keys.decryptName(name); err == nil {
		return fmt.Errorf("%q is a readable entry, not a leftover object", name)
	}
	return s.withWriteLock(func() error {
		return os.Remove(filepath.Join(s.dataDir, objectsDir, name))
	})
}

// ReencryptOptions describes a change of recipients or store key.
type ReencryptOptions struct {
	// Recipients to encrypt everything to from now on.
	Recipients []string
	// Rotate replaces the store key. Filenames and entry MACs change, so
	// someone who was once a recipient and kept the old key file can no longer
	// derive names or forge entries. Use it whenever a recipient is removed.
	Rotate bool
	// BeforeWrite runs once every entry has been read and verified and the new
	// key file has been checked, but before anything is written. Callers use it
	// to persist the new recipients only for a change that will go ahead.
	BeforeWrite func() error
	// BeforeCommit runs after all new objects are written and just before the
	// key file is replaced, with the ID of the key that will be active.
	BeforeCommit func(newKeyID string) error
	// Names labels new members in the member list, by recipient. Members
	// already in the list keep their name unless one is given here.
	Names map[string]string
}

// Reencrypt rewrites every entry and the key file for new recipients, and
// optionally under a new store key. It needs the exclusive store lock.
//
// Order of operations: every entry is read and verified first; the new key
// file is test-decrypted so you cannot lock yourself out; new objects are
// written; replacing the key file is the single commit point; old objects are
// removed last. Before the commit the old state is fully intact, after it the
// new one is. An interrupted rotation leaves unreadable leftover objects,
// which List reports and RemoveObject can delete.
func (s *Store) Reencrypt(opts ReencryptOptions) (int, error) {
	if !s.lock.Exclusive() {
		return 0, errors.New("re-encryption requires the exclusive store lock")
	}
	if len(opts.Recipients) == 0 {
		return 0, errors.New("no recipients specified")
	}
	if err := s.Load(); err != nil {
		return 0, err
	}

	paths, _, err := s.List()
	if err != nil {
		return 0, err
	}
	type entry struct {
		path    string
		data    []byte
		counter uint64
	}
	entries := make([]entry, 0, len(paths))
	defer func() {
		for _, e := range entries {
			clear(e.data)
		}
	}()
	for _, p := range paths {
		data, counter, err := s.getEntry(p)
		if err != nil {
			return 0, fmt.Errorf("cannot re-encrypt %s: %w (nothing was changed)", p, err)
		}
		entries = append(entries, entry{p, data, counter})
	}

	master, keys := s.master, s.keys
	if opts.Rotate {
		master = make([]byte, masterLen)
		if _, err := io.ReadFull(rand.Reader, master); err != nil {
			return 0, err
		}
		if keys, err = deriveKeys(master); err != nil {
			return 0, err
		}
	}

	body := keyBody{
		Gen:     s.body.Gen + 1,
		Members: nextMembers(s.body.Members, opts.Recipients, opts.Names, time.Now()),
		Prev:    s.body.Prev,
	}
	if opts.Rotate {
		// Carry the key being replaced, so other members can tell that this
		// rotation was made by someone who held it.
		body.Prev = append([][]byte{s.master}, s.body.Prev...)
		if len(body.Prev) > maxPrevKeys {
			body.Prev = body.Prev[:maxPrevKeys]
		}
	}
	keyPayload, err := encodeKeyPayload(master, body)
	if err != nil {
		return 0, err
	}
	defer clear(keyPayload)
	encryptedKey, err := s.backend.Encrypt(keyPayload, opts.Recipients)
	if err != nil {
		return 0, fmt.Errorf("failed to encrypt the store key: %w", err)
	}
	if check, err := s.backend.Decrypt(encryptedKey); err != nil || !bytes.Equal(check, keyPayload) {
		return 0, errors.New("the new recipients do not include a key you hold, so you would lose access to the store; nothing was changed")
	}

	if opts.BeforeWrite != nil {
		if err := opts.BeforeWrite(); err != nil {
			return 0, err
		}
	}

	newMarks := make(map[string]marks.Mark, len(entries))
	for _, e := range entries {
		counter := e.counter + 1 // a rewritten entry is a new version
		enc, err := s.backend.Encrypt(keys.sealEntry(e.path, counter, e.data), opts.Recipients)
		if err != nil {
			return 0, fmt.Errorf("failed to encrypt %s: %w", e.path, err)
		}
		name, err := keys.encryptName(e.path)
		if err != nil {
			return 0, err
		}
		if err := fsutil.WriteFileAtomic(filepath.Join(s.dataDir, objectsDir, name), enc); err != nil {
			return 0, err
		}
		newMarks[name] = marks.Mark{Counter: counter}
	}
	// Deleted entries stay deleted under the new names.
	if s.marks != nil && opts.Rotate {
		for oldName, m := range s.marks.All() {
			if !m.Deleted {
				continue
			}
			if path, err := s.keys.decryptName(oldName); err == nil {
				if newName, err := keys.encryptName(path); err == nil {
					newMarks[newName] = m
				}
			}
		}
	}

	if opts.BeforeCommit != nil {
		if err := opts.BeforeCommit(keys.id); err != nil {
			return 0, err
		}
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(s.dataDir, keyFilename), encryptedKey); err != nil {
		return 0, err
	}

	oldKeys := s.keys
	s.keys, s.master, s.recipients, s.body, s.legacy = keys, master, opts.Recipients, body, false
	if s.marks != nil {
		var err error
		if opts.Rotate {
			err = s.marks.Rebase(keys.id, newMarks)
		} else {
			for name, m := range newMarks {
				if e := s.marks.Observe(name, m.Counter); e != nil {
					err = e
				}
			}
		}
		if err != nil {
			return len(entries), fmt.Errorf("the store was updated, but recording the new versions on this machine failed: %w", err)
		}
	}

	if opts.Rotate {
		for _, e := range entries {
			if name, err := oldKeys.encryptName(e.path); err == nil {
				os.Remove(filepath.Join(s.dataDir, objectsDir, name))
			}
		}
	}
	return len(entries), nil
}
