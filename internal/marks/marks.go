// Package marks remembers, on this machine only, the newest version of each
// entry that has been seen, so that replacing an entry with an older (or a
// deleted) one can be noticed. Entries are identified by their encrypted
// filename, so the file reveals nothing a copy of the store folder does not.
//
// The state lives outside the synced store, one file per profile. It belongs
// to one store key: when the key changes the marks start afresh.
package marks

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/pdvcs/xpass/internal/fsutil"
)

// Mark is what was last seen for one entry.
type Mark struct {
	Counter uint64 `json:"c"`
	// Deleted means the entry was seen to be removed at Counter, so a copy of
	// that version, or an older one, must not reappear.
	Deleted bool `json:"d,omitempty"`
}

type fileFormat struct {
	Version int             `json:"version"`
	KeyID   string          `json:"key_id"`
	Marks   map[string]Mark `json:"marks"`
}

// LockTimeout bounds how long updates wait for another xpass process.
var LockTimeout = 10 * time.Second

// File is a file-backed set of marks. It is safe for use by several
// processes: every change re-reads the file under a lock and merges.
type File struct {
	path  string
	keyID string
	cache map[string]Mark
}

// Open returns the marks stored at path. Nothing is read until Bind.
func Open(path string) *File { return &File{path: path} }

func (f *File) read() (fileFormat, error) {
	var ff fileFormat
	b, err := os.ReadFile(f.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fileFormat{Version: 1, Marks: map[string]Mark{}}, nil
		}
		return ff, err
	}
	if err := json.Unmarshal(b, &ff); err != nil {
		return ff, fmt.Errorf("%s: %w", f.path, err)
	}
	if ff.Version > 1 {
		return ff, fmt.Errorf("%s was written by a newer xpass", f.path)
	}
	if ff.Marks == nil {
		ff.Marks = map[string]Mark{}
	}
	return ff, nil
}

func (f *File) write(ff fileFormat) error {
	ff.Version = 1
	b, err := json.Marshal(ff)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(f.path, b)
}

// modify applies fn to the current contents under a lock and saves the result.
func (f *File) modify(fn func(*fileFormat)) error {
	if err := os.MkdirAll(filepath.Dir(f.path), 0700); err != nil {
		return err
	}
	lock, err := fsutil.AcquireLock(f.path+".lock", true, LockTimeout, nil)
	if err != nil {
		return err
	}
	defer lock.Release()

	ff, err := f.read()
	if err != nil {
		return err
	}
	if ff.KeyID != f.keyID {
		ff = fileFormat{Version: 1, KeyID: f.keyID, Marks: map[string]Mark{}}
	}
	fn(&ff)
	if err := f.write(ff); err != nil {
		return err
	}
	f.cache = ff.Marks
	return nil
}

// Bind ties the marks to a store key. Marks recorded for another key are
// ignored (and replaced on the next change).
func (f *File) Bind(keyID string) error {
	f.keyID = keyID
	ff, err := f.read()
	if err != nil {
		return err
	}
	if ff.KeyID != keyID {
		ff.Marks = map[string]Mark{}
	}
	f.cache = ff.Marks
	return nil
}

// refresh re-reads the file so that marks written by other processes are seen.
func (f *File) refresh() {
	if ff, err := f.read(); err == nil && ff.KeyID == f.keyID {
		f.cache = ff.Marks
	}
}

// Get returns the mark for an entry.
func (f *File) Get(name string) (Mark, bool) {
	f.refresh()
	m, ok := f.cache[name]
	return m, ok
}

// All returns a copy of all marks.
func (f *File) All() map[string]Mark {
	f.refresh()
	out := make(map[string]Mark, len(f.cache))
	for k, v := range f.cache {
		out[k] = v
	}
	return out
}

// Observe records that an entry was seen at counter. It only ever raises the
// mark. It reports nothing if the mark is already at least that high.
func (f *File) Observe(name string, counter uint64) error {
	if cur, ok := f.Get(name); ok && cur.Counter >= counter {
		return nil
	}
	return f.modify(func(ff *fileFormat) {
		if cur, ok := ff.Marks[name]; !ok || cur.Counter < counter {
			ff.Marks[name] = Mark{Counter: counter}
		}
	})
}

// Tombstone records that an entry was deleted at counter (or later).
func (f *File) Tombstone(name string, counter uint64) error {
	return f.modify(func(ff *fileFormat) {
		if cur := ff.Marks[name]; cur.Counter > counter {
			counter = cur.Counter
		}
		ff.Marks[name] = Mark{Counter: counter, Deleted: true}
	})
}

// Trust sets the mark to exactly this version, even if that lowers it. It is
// how the user accepts a version that looks like a rollback.
func (f *File) Trust(name string, counter uint64) error {
	return f.modify(func(ff *fileFormat) { ff.Marks[name] = Mark{Counter: counter} })
}

// Rebase replaces all marks and binds them to a new store key. It is used
// after the key is rotated.
func (f *File) Rebase(keyID string, m map[string]Mark) error {
	f.keyID = keyID
	return f.modify(func(ff *fileFormat) { ff.Marks = m })
}

// Names returns the names of entries that are not marked deleted, sorted.
func (f *File) Names() []string {
	var out []string
	for k, v := range f.All() {
		if !v.Deleted {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
