package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pdvcs/xpass/internal/entry"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) setCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "set [path] [field] [value]",
		Short: "Set, change or delete one field, or the notes, of an existing entry",
		Long: `Change one field of an existing entry without opening an editor.

  xpass set bank username bob          set or replace a field
  xpass set bank url                   ask for the value instead of taking it as an argument
  xpass set bank username --delete     remove the field
  xpass set bank password              replace the password (first line)

With --notes, replace all the notes of the entry instead of a field, reading
them from stdin (end with Ctrl+D); with --notes --delete, remove them:

  xpass set bank --notes < notes.txt
  xpass set bank --notes --delete

Notes are the lines after the first that are not fields. The new notes go at
the end, and no line of them may read as a field ("key: value").

Otherwise the rest of the entry, including notes, is left exactly as it was. A value is
a single line. If the value is left out it is read without echo, or from
stdin if that is not a terminal, which keeps it out of your shell history.
The password is always read that way and is never accepted as an argument.`,
		Args: cobra.RangeArgs(1, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			remove, _ := cmd.Flags().GetBool("delete")
			if notes, _ := cmd.Flags().GetBool("notes"); notes {
				if len(args) != 1 {
					return errors.New("--notes takes only the entry path")
				}
				return a.setNotes(cmd, args[0], remove)
			}
			if len(args) < 2 {
				return errors.New("a field name is required (or use --notes)")
			}
			path, key := args[0], args[1]
			isPassword := strings.EqualFold(key, entry.PasswordKey)

			// Check the request before asking for the passphrase or any value.
			switch {
			case remove && len(args) == 3:
				return errors.New("--delete does not take a value")
			case remove && isPassword:
				return errors.New("the password cannot be deleted; use `xpass set` to replace it or `xpass rm` to remove the entry")
			case isPassword && len(args) == 3:
				return errors.New("the password is not accepted as an argument (it would end up in your shell history); omit it to be asked, or pipe it on stdin")
			case !isPassword:
				if err := entry.ValidateKey(key); err != nil {
					return err
				}
				if len(args) == 3 {
					if err := entry.New("").Set(key, args[2]); err != nil {
						return err
					}
				}
			}
			if err := store.ValidatePath(path); err != nil {
				return err
			}

			s, err := a.store()
			if err != nil {
				return err
			}

			// Version first: if the entry changes in between, saving fails safe.
			version, err := s.Version(path)
			if err != nil {
				return err
			}
			data, err := s.Get(path)
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%s: entry not found (use add to create it)", path)
			}
			if err != nil {
				return fmt.Errorf("failed to get password: %w", err)
			}
			e := entry.Parse(data)
			before := e.Bytes()

			var done string
			switch {
			case remove:
				if !e.Remove(key) {
					return fmt.Errorf("%s: no %q field", path, key)
				}
				done = fmt.Sprintf("Removed %s from %s", key, path)

			case isPassword:
				pw, err := a.Prompt.Secret(fmt.Sprintf("New password for %s", path))
				if err != nil {
					return err
				}
				err = e.SetPassword(string(pw))
				clear(pw)
				if err != nil {
					return err
				}
				done = fmt.Sprintf("Changed the password of %s", path)

			default:
				var value string
				if len(args) == 3 {
					value = args[2]
				} else {
					v, err := a.Prompt.Secret(fmt.Sprintf("Value for %s on %s", key, path))
					if err != nil {
						return err
					}
					value = string(v)
					clear(v)
				}
				if err := e.Set(key, value); err != nil {
					return err
				}
				done = fmt.Sprintf("Set %s on %s", key, path)
			}

			if bytes.Equal(e.Bytes(), before) {
				fmt.Fprintln(cmd.ErrOrStderr(), "No changes made.")
				return nil
			}
			if err := s.SetIf(path, e.Bytes(), version); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return fmt.Errorf("%s was changed by someone else in the meantime; nothing was written (run the command again)", path)
				}
				return fmt.Errorf("failed to save: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), done)
			return nil
		},
	}
	c.Flags().BoolP("delete", "d", false, "Remove the field (or, with --notes, the notes)")
	c.Flags().Bool("notes", false, "Replace the notes, read from stdin")
	return c
}

// setNotes replaces or removes all notes of an entry. The notes are read
// before the store is opened so a bad request fails before the passphrase.
func (a *App) setNotes(cmd *cobra.Command, path string, remove bool) error {
	if err := store.ValidatePath(path); err != nil {
		return err
	}
	var text string
	if !remove {
		fmt.Fprintf(cmd.ErrOrStderr(), "Enter notes for %s (press Ctrl+D when finished):\n", path)
		data, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return err
		}
		text = string(data)
		// Check them now, on a scratch entry, before the passphrase is asked for.
		if err := entry.New("").SetNotes(text); err != nil {
			return err
		}
	}

	s, err := a.store()
	if err != nil {
		return err
	}
	version, err := s.Version(path)
	if err != nil {
		return err
	}
	data, err := s.Get(path)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%s: entry not found (use add to create it)", path)
	}
	if err != nil {
		return fmt.Errorf("failed to get password: %w", err)
	}
	e := entry.Parse(data)
	before := e.Bytes()

	var done string
	if remove {
		if !e.RemoveNotes() {
			return fmt.Errorf("%s: no notes", path)
		}
		done = fmt.Sprintf("Removed the notes from %s", path)
	} else {
		if err := e.SetNotes(text); err != nil {
			return err
		}
		done = fmt.Sprintf("Set the notes on %s", path)
	}

	if bytes.Equal(e.Bytes(), before) {
		fmt.Fprintln(cmd.ErrOrStderr(), "No changes made.")
		return nil
	}
	if err := s.SetIf(path, e.Bytes(), version); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return fmt.Errorf("%s was changed by someone else in the meantime; nothing was written (run the command again)", path)
		}
		return fmt.Errorf("failed to save: %w", err)
	}
	fmt.Fprintln(cmd.OutOrStdout(), done)
	return nil
}
