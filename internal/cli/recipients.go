package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

const revocationNote = `Removing a recipient rotates the store key and re-encrypts every entry, so they
cannot read anything written from now on and cannot forge entries. They can
still read any copy of the store they already have (backups, sync history). Change
the passwords that matter.`

// validateRecipient checks a recipient for the profile's backend. New age
// recipients must be post-quantum keys: X25519 keys are no longer considered
// safe for long-term secrecy, and age cannot mix the two kinds in one store.
func validateRecipient(backendName, r string) error {
	if backendName == "age" {
		_, pq, err := backend.ParseAgeRecipient(r)
		switch {
		case err != nil:
			return fmt.Errorf("invalid recipient %q: expected a post-quantum age public key (age1pq1...)", r)
		case !pq:
			return fmt.Errorf("recipient %s is an X25519 age key, which xpass no longer accepts for new recipients; create a post-quantum key with `xpass keygen` (or age-keygen, which makes one by default) and use its age1pq1... public key", short(r))
		}
		return nil
	}
	if r == "" || strings.HasPrefix(r, "-") || strings.ContainsAny(r, " \t\r\n") {
		return fmt.Errorf("invalid recipient %q", r)
	}
	return nil
}

// short abbreviates a public key for messages; post-quantum ones are about
// 2000 characters long.
func short(r string) string {
	if len(r) <= 24 {
		return r
	}
	return r[:16] + "..." + r[len(r)-6:]
}

func shortList(rs []string) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = short(r)
	}
	return strings.Join(out, ", ")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (a *App) profileRecipients() (config.Profile, error) {
	return config.GetProfile(a.Cfg, a.Profile)
}

// reencrypt switches the profile to the given recipients and re-encrypts the
// store. The config is updated once the store has verified that the change can
// go ahead and just before the first write. That is safe in both directions (a
// recipient that is only being added or only being removed never gets more
// access than intended by an interrupted run), and an interrupted run can be
// finished by running `xpass rekey`.
func (a *App) reencrypt(cmd *cobra.Command, recipients []string, rotate bool) error {
	s, err := a.storeExclusive()
	if err != nil {
		return err
	}

	setProfile := func(fn func(*config.Profile)) error {
		cfg, err := config.Update(func(c *config.Config) error {
			p, ok := c.Profiles[a.Profile]
			if !ok {
				return fmt.Errorf("profile %q disappeared from the config", a.Profile)
			}
			fn(&p)
			c.Profiles[a.Profile] = p
			return nil
		})
		if err == nil {
			a.Cfg = cfg
		}
		return err
	}

	configChanged := false
	n, err := s.Reencrypt(store.ReencryptOptions{
		Recipients: recipients,
		Rotate:     rotate,
		BeforeWrite: func() error {
			configChanged = true
			return setProfile(func(p *config.Profile) { p.Recipients = recipients })
		},
		BeforeCommit: func(newID string) error {
			if !rotate {
				return nil
			}
			return setProfile(func(p *config.Profile) { p.NextKeyID = newID })
		},
	})
	if err != nil {
		if configChanged {
			return fmt.Errorf("%w\nThe config already lists the new recipients; run `xpass rekey` to finish bringing the store in line with it", err)
		}
		return err
	}
	if rotate {
		if err := setProfile(func(p *config.Profile) { p.KeyID, p.NextKeyID = s.KeyID(), "" }); err != nil {
			return err
		}
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Re-encrypted %d entr%s for %d recipient%s.\n", n, plural(n, "y", "ies"), len(recipients), plural(len(recipients), "", "s"))
	return nil
}

// confirm asks unless force is set.
func (a *App) confirm(msg string, force bool) error {
	if force {
		return nil
	}
	ok, err := a.Prompt.Confirm(msg)
	if errors.Is(err, prompt.ErrNotInteractive) {
		return errors.New("this needs confirmation; use --force when there is no terminal")
	}
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("aborted; nothing was changed")
	}
	return nil
}

func (a *App) recipientsCmd() *cobra.Command {
	list := &cobra.Command{
		Use:   "recipients",
		Short: "List or change who can decrypt this store",
		Long: `List the recipients of the profile, or add or remove some.

Adding a recipient re-encrypts every entry so the new recipient can read it.
` + revocationNote,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := a.profileRecipients()
			if err != nil {
				return err
			}
			for _, r := range p.Recipients {
				fmt.Fprintln(cmd.OutOrStdout(), r)
			}
			return nil
		},
	}

	add := &cobra.Command{
		Use:   "add [recipient...]",
		Short: "Let more recipients decrypt everything",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := a.profileRecipients()
			if err != nil {
				return err
			}
			force, _ := cmd.Flags().GetBool("force")

			if p.Backend == "age" && !backend.AllPQ(p.Recipients) {
				return fmt.Errorf("profile %q still uses X25519 keys, and age cannot mix them with post-quantum ones; move the store first with `xpass pq switch` (see `xpass pq status`)", a.Profile)
			}
			next := append([]string(nil), p.Recipients...)
			for _, r := range args {
				if err := validateRecipient(p.Backend, r); err != nil {
					return err
				}
				if contains(next, r) {
					return fmt.Errorf("%s is already a recipient", short(r))
				}
				next = append(next, r)
			}
			if err := a.confirm(fmt.Sprintf("Give %s access to every entry in profile %q?", shortList(args), a.Profile), force); err != nil {
				return err
			}
			return a.reencrypt(cmd, next, false)
		},
	}

	remove := &cobra.Command{
		Use:   "remove [recipient...]",
		Short: "Stop encrypting to recipients (rotates the store key)",
		Long:  "Stop encrypting to recipients.\n\n" + revocationNote,
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := a.profileRecipients()
			if err != nil {
				return err
			}
			force, _ := cmd.Flags().GetBool("force")

			var next []string
			for _, r := range p.Recipients {
				if !contains(args, r) {
					next = append(next, r)
				}
			}
			for _, r := range args {
				if !contains(p.Recipients, r) {
					return fmt.Errorf("%s is not a recipient of profile %q", short(r), a.Profile)
				}
			}
			if len(next) == 0 {
				return errors.New("a store needs at least one recipient")
			}
			if err := a.confirm(fmt.Sprintf("Remove %s? This rotates the store key and re-encrypts every entry.", shortList(args)), force); err != nil {
				return err
			}
			return a.reencrypt(cmd, next, true)
		},
	}

	for _, c := range []*cobra.Command{add, remove} {
		c.Flags().BoolP("force", "f", false, "Do not ask for confirmation")
	}
	list.AddCommand(add, remove)
	return list
}

func (a *App) rekeyCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "rekey",
		Short: "Replace the store key and re-encrypt every entry",
		Long: `Replace the store key and re-encrypt every entry for the profile's current
recipients. Use it if the key file may have been exposed, or to finish an
interrupted recipient change.

All entry names change, so sync tools will see every object replaced.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := a.profileRecipients()
			if err != nil {
				return err
			}
			force, _ := cmd.Flags().GetBool("force")
			if err := a.confirm(fmt.Sprintf("Rotate the store key of profile %q and re-encrypt every entry?", a.Profile), force); err != nil {
				return err
			}
			return a.reencrypt(cmd, p.Recipients, true)
		},
	}
	c.Flags().BoolP("force", "f", false, "Do not ask for confirmation")
	return c
}

func (a *App) pruneCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "prune",
		Short: "Delete unreadable leftover objects",
		Long: `Delete objects in the store whose names cannot be decrypted.

These are normally leftovers of an interrupted key rotation. They can also be
damaged or foreign files, so you are asked first. Real entries are never deleted.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}
			_, unreadable, err := s.List()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(unreadable) == 0 {
				fmt.Fprintln(out, "Nothing to prune.")
				return nil
			}
			force, _ := cmd.Flags().GetBool("force")
			if err := a.confirm(fmt.Sprintf("Delete %d unreadable object%s?", len(unreadable), plural(len(unreadable), "", "s")), force); err != nil {
				return err
			}
			for _, name := range unreadable {
				if err := s.RemoveObject(name); err != nil {
					return err
				}
			}
			fmt.Fprintf(out, "Deleted %d object%s.\n", len(unreadable), plural(len(unreadable), "", "s"))
			return nil
		},
	}
	c.Flags().BoolP("force", "f", false, "Do not ask for confirmation")
	return c
}
