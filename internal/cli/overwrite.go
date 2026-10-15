package cli

import (
	"errors"
	"fmt"

	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/pdvcs/xpass/internal/store"
)

// confirmOverwrite decides whether it is OK to write to path: the entry does
// not exist yet, force is set, or the user agrees. It runs before any secret
// is collected so a "no" costs nothing. It returns the entry's version, to be
// passed to writeEntry so that a change made by someone else in the meantime
// is detected instead of silently overwritten.
func (a *App) confirmOverwrite(s *store.Store, path string, force bool) (version string, err error) {
	version, err = s.Version(path)
	if err != nil {
		return "", err
	}
	if version == "" || force {
		return version, nil
	}
	ok, err := a.Prompt.Confirm(fmt.Sprintf("%s already exists. Overwrite?", path))
	if errors.Is(err, prompt.ErrNotInteractive) {
		return "", fmt.Errorf("%s already exists; use --force to overwrite it", path)
	}
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("aborted; nothing was changed")
	}
	return version, nil
}

// writeEntry stores data at path. Unless force is set, it only writes if the
// entry is still at the given version.
func writeEntry(s *store.Store, path string, data []byte, version string, force bool) error {
	if force {
		return s.Set(path, data)
	}
	err := s.SetIf(path, data, version)
	if errors.Is(err, store.ErrConflict) {
		return fmt.Errorf("%s was changed by someone else in the meantime; nothing was written (run the command again)", path)
	}
	return err
}
