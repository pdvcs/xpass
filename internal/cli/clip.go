package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/pdvcs/xpass/internal/procutil"
	"github.com/spf13/cobra"
)

const defaultClearAfter = 45

func sumHex(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// addClipFlags adds the flags shared by commands that can copy to the clipboard.
func addClipFlags(c *cobra.Command) {
	c.Flags().BoolP("clip", "c", false, "Copy the password to the clipboard instead of printing it")
	c.Flags().Int("clear-after", defaultClearAfter, "Seconds before the clipboard is cleared (0: never)")
}

// copyToClipboard puts text on the clipboard and schedules it to be cleared.
func (a *App) copyToClipboard(cmd *cobra.Command, text, label string) error {
	if text == "" {
		return errors.New("nothing to copy: the value is empty")
	}
	after, _ := cmd.Flags().GetInt("clear-after")
	if after < 0 {
		return errors.New("--clear-after must not be negative")
	}
	if err := a.Clipboard.Copy(text); err != nil {
		return fmt.Errorf("failed to copy to clipboard: %w", err)
	}
	if after == 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Copied %s to the clipboard.\n", label)
		return nil
	}
	if err := a.ScheduleClear(sumHex(text), time.Duration(after)*time.Second); err != nil {
		return fmt.Errorf("copied, but could not schedule clearing the clipboard: %w", err)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Copied %s to the clipboard. It will be cleared in %d seconds.\n", label, after)
	return nil
}

// spawnClear starts a detached helper that clears the clipboard later. The
// helper gets only a hash of the secret, never the secret itself.
func spawnClear(sum string, after time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "clipboard-clear", "--sha256", sum, "--after", strconv.Itoa(int(after.Seconds())))
	procutil.Detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// clipboardClearCmd is the hidden helper run by spawnClear. It clears the
// clipboard after a delay, but only if it still holds the copied value.
func (a *App) clipboardClearCmd() *cobra.Command {
	c := &cobra.Command{
		Use:    "clipboard-clear",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sum, _ := cmd.Flags().GetString("sha256")
			after, _ := cmd.Flags().GetInt("after")
			time.Sleep(time.Duration(after) * time.Second)

			current, err := a.Clipboard.Paste()
			if err != nil {
				return nil // nothing useful to do; stay quiet
			}
			if sumHex(current) == sum || sumHex(strings.TrimRight(current, "\r\n")) == sum {
				return a.Clipboard.Clear()
			}
			return nil
		},
	}
	c.Flags().String("sha256", "", "hash of the value to clear")
	c.Flags().Int("after", 0, "seconds to wait before clearing")
	return c
}
