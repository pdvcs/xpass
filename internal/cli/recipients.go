package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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

// fingerprint is a short name for a public key that people can compare by eye
// or read out: the first 10 bytes of SHA-256 over a fixed label and the
// recipient string, in hex groups of four ("3f9a-b271-0c5d-e8a4-17f2"). It is
// derived from the public key only, so every computer shows the same one. A
// gpg recipient is already a short name (a key ID or an address): it is
// returned as it is.
func fingerprint(backendName, r string) string {
	if backendName != "age" {
		return r
	}
	sum := sha256.Sum256([]byte("xpass recipient fingerprint v1\n" + r))
	h := hex.EncodeToString(sum[:10])
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20]
}

// recipientProblems lists what is wrong with the profile's recipients in the
// config: keys that do not parse (a stray or missing character fails the
// bech32 checksum), or a mix of post-quantum and X25519 keys. It needs no
// store and decrypts nothing.
func recipientProblems(p config.Profile) []string {
	var out []string
	if p.Backend != "age" {
		for i, r := range p.Recipients {
			if r == "" || strings.HasPrefix(r, "-") || strings.ContainsAny(r, " \t\r\n") {
				out = append(out, fmt.Sprintf("recipients[%d] (%q) is not a valid recipient", i, r))
			}
		}
		return out
	}
	var npq, nx int
	for i, r := range p.Recipients {
		_, pq, err := backend.ParseAgeRecipient(r)
		switch {
		case err != nil:
			out = append(out, fmt.Sprintf("recipients[%d] (%s) is not a valid age public key: %v", i, short(r), err))
		case pq:
			npq++
		default:
			nx++
		}
	}
	if npq > 0 && nx > 0 {
		out = append(out, "recipients mixes post-quantum (age1pq1...) and X25519 (age1...) keys, which age cannot encrypt to together")
	}
	return out
}

// recipientLabel is the fingerprint and the abbreviated key, for display.
func recipientLabel(backendName, r string) string {
	if backendName != "age" {
		return short(r)
	}
	return fingerprint(backendName, r) + "  " + short(r)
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

// recipientChange describes a change of who can decrypt the store.
type recipientChange struct {
	add, remove []string
	// set, if not nil, replaces the whole list (used by `pq switch`).
	set   []string
	names map[string]string // names for new members
	// rotate replaces the store key (required when anyone loses access).
	rotate bool
	// force skips the question before a version 1 store is upgraded.
	force bool
}

// apply computes the new recipient list from the current one.
func (ch recipientChange) apply(cur []string) []string {
	if ch.set != nil {
		return ch.set
	}
	var next []string
	for _, r := range cur {
		if !contains(ch.remove, r) {
			next = append(next, r)
		}
	}
	for _, r := range ch.add {
		if !contains(next, r) {
			next = append(next, r)
		}
	}
	return next
}

const upgradeNote = "This also upgrades the store so that it carries its own member list, and other members then follow changes automatically. xpass releases from before member lists cannot open the store afterwards, so every member should update xpass first. Continue?"

// reencrypt changes the profile's recipients and re-encrypts the store. The
// change is applied to the member list in the store's key file as it is now,
// not to this computer's possibly outdated copy, so a member added on another
// computer is never dropped by accident.
//
// The config is updated once the store has verified that the change can go
// ahead and just before the first write. That is safe in both directions (a
// recipient that is only being added or only being removed never gets more
// access than intended by an interrupted run).
func (a *App) reencrypt(cmd *cobra.Command, ch recipientChange) error {
	s, err := a.storeExclusive()
	if err != nil {
		return err
	}
	return a.reencryptStore(cmd, s, ch)
}

// reencryptStore is reencrypt for a store the caller already opened with the
// exclusive lock.
func (a *App) reencryptStore(cmd *cobra.Command, s *store.Store, ch recipientChange) error {
	if err := s.Load(); err != nil {
		return err
	}
	recipients := ch.apply(s.Recipients())
	if len(recipients) == 0 {
		return errors.New("a store needs at least one recipient")
	}
	// A version 1 store is still rewritten: that finishes an interrupted
	// change, whose new recipients are already in the config.
	if !ch.rotate && !s.Legacy() && slices.Equal(recipients, s.Recipients()) {
		fmt.Fprintln(cmd.OutOrStdout(), "Nothing to change: the store's member list already has these recipients.")
		return nil
	}
	if s.Legacy() {
		if err := a.confirm(upgradeNote, ch.force); err != nil {
			return err
		}
	}
	rotate := ch.rotate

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
		Names:      ch.names,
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
			return fmt.Errorf("%w\nThe change was not completed and the store still has its previous members; run the command again (afterwards `xpass prune` removes any leftover files)", err)
		}
		return err
	}
	if err := setProfile(func(p *config.Profile) {
		p.KeyID, p.NextKeyID, p.RosterGen = s.KeyID(), "", s.Gen()
	}); err != nil {
		return err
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

The list is the full public keys, one per line, so it can be piped or pasted.
With --fingerprints each line is a short fingerprint and the abbreviated key,
for comparing keys by eye.

Adding a recipient re-encrypts every entry so the new recipient can read it.
` + revocationNote,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := a.profileRecipients()
			if err != nil {
				return err
			}
			for _, bad := range recipientProblems(p) {
				fmt.Fprintf(a.Err, "warning: %s\n", bad)
			}
			withFP, _ := cmd.Flags().GetBool("fingerprints")
			for _, r := range p.Recipients {
				if withFP {
					fmt.Fprintln(cmd.OutOrStdout(), recipientLabel(p.Backend, r))
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), r)
				}
			}
			return nil
		},
	}
	list.Flags().Bool("fingerprints", false, "show a short fingerprint and the abbreviated key instead of the full keys")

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
			name, _ := cmd.Flags().GetString("name")
			var names map[string]string
			if name != "" {
				if len(args) != 1 {
					return errors.New("--name labels a single recipient")
				}
				names = map[string]string{args[0]: name}
			}
			return a.reencrypt(cmd, recipientChange{add: args, names: names, force: force})
		},
	}
	add.Flags().String("name", "", "name to show for the new member in `xpass team`")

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
			return a.reencrypt(cmd, recipientChange{remove: args, rotate: true, force: force})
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
			if _, err := a.profileRecipients(); err != nil {
				return err
			}
			force, _ := cmd.Flags().GetBool("force")
			if err := a.confirm(fmt.Sprintf("Rotate the store key of profile %q and re-encrypt every entry?", a.Profile), force); err != nil {
				return err
			}
			return a.reencrypt(cmd, recipientChange{rotate: true, force: force})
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
