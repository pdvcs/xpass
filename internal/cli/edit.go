package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

// editorCommand returns the editor to run as a command line: $VISUAL, then
// $EDITOR, then a platform default.
func editorCommand() []string {
	for _, env := range []string{"VISUAL", "EDITOR"} {
		if f := strings.Fields(os.Getenv(env)); len(f) > 0 {
			return f
		}
	}
	if runtime.GOOS == "windows" {
		return []string{"notepad"}
	}
	if _, err := exec.LookPath("vim"); err == nil {
		return []string{"vim"}
	}
	return []string{"vi"}
}

// editorArgs adds flags that stop vim and neovim from leaving copies of the
// plaintext in swap, backup, undo and viminfo files.
func editorArgs(fields []string) []string {
	name := strings.TrimSuffix(filepath.Base(fields[0]), ".exe")
	args := append([]string{}, fields[1:]...)
	if name == "vim" || name == "nvim" {
		args = append(args, "-n", "-i", "NONE", "-c", "set nobackup nowritebackup noundofile")
	}
	return args
}

// runEditor runs the user's editor on path, attached to the terminal.
func runEditor(path string) error {
	fields := editorCommand()
	cmd := exec.Command(fields[0], append(editorArgs(fields), path)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor %q failed: %w", fields[0], err)
	}
	return nil
}

// secureTempDir creates a private directory for the plaintext being edited.
// On Linux it prefers /dev/shm so the plaintext never reaches a disk.
func secureTempDir() (string, error) {
	base := os.TempDir()
	if runtime.GOOS == "linux" {
		if st, err := os.Stat("/dev/shm"); err == nil && st.IsDir() {
			base = "/dev/shm"
		}
	}
	return os.MkdirTemp(base, "xpass-edit-") // mode 0700
}

// wipe overwrites a file with zeros before removing its directory. This is
// best effort: journaling and copy-on-write filesystems may keep old blocks.
func wipe(dir, file string) {
	if st, err := os.Stat(file); err == nil {
		if f, err := os.OpenFile(file, os.O_WRONLY, 0); err == nil {
			f.Write(make([]byte, st.Size()))
			f.Sync()
			f.Close()
		}
	}
	os.RemoveAll(dir)
}

func (a *App) editCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "edit [path]",
		Short: "Edit an entry in $EDITOR (creates it if it does not exist)",
		Long: `Edit an entry in your editor ($VISUAL, then $EDITOR).

The plaintext is written to a private temporary file (in /dev/shm on Linux)
with a neutral name, and wiped afterwards. vim and nvim are started without
swap, backup, undo and viminfo files. Other editors may keep their own copies
of the text, so check their settings. The editor command is split on spaces;
quoting is not supported.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}
			path := args[0]

			// Read the version first: if the entry changes in between, saving
			// fails safe with a conflict instead of overwriting the change.
			version, err := s.Version(path)
			if err != nil {
				return err
			}
			old, err := s.Get(path)
			isNew := errors.Is(err, store.ErrNotFound)
			if err != nil && !isNew {
				return fmt.Errorf("failed to get password: %w", err)
			}
			if isNew {
				if err := store.ValidatePath(path); err != nil {
					return err
				}
				old = nil
			}

			dir, err := secureTempDir()
			if err != nil {
				return fmt.Errorf("failed to create a private temporary directory: %w", err)
			}
			file := filepath.Join(dir, "entry.txt")
			defer wipe(dir, file)

			if err := os.WriteFile(file, old, 0600); err != nil {
				return err
			}
			if err := a.Editor(file); err != nil {
				return err
			}
			edited, err := os.ReadFile(file)
			if err != nil {
				return fmt.Errorf("failed to read the edited file: %w", err)
			}

			if bytes.Equal(edited, old) {
				fmt.Fprintln(cmd.ErrOrStderr(), "No changes made.")
				return nil
			}
			if len(bytes.TrimSpace(edited)) == 0 {
				return errors.New("the edited contents are empty; nothing was saved (use rm to delete an entry)")
			}
			if edited[len(edited)-1] != '\n' {
				edited = append(edited, '\n')
			}

			if err := s.SetIf(path, edited, version); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return fmt.Errorf("%s was changed by someone else while you were editing; your edits were not saved (run edit again)", path)
				}
				return fmt.Errorf("failed to save: %w", err)
			}
			verb := "Updated"
			if isNew {
				verb = "Created"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", verb, path)
			return nil
		},
	}
}
