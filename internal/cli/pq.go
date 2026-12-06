package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

const pqAfterNote = `Copies of the store made before the switch (backups, sync or git history)
are still encrypted to the old X25519 keys, and the move cannot change them. If
the store has ever been somewhere you do not fully trust, change the passwords
that matter most. The old key is kept at %s
so you can still open such backups; delete it once you no longer need them.`

const gpgPQNote = `xpass does not change gpg keys. A Curve25519 (cv25519) encryption key, the
default in recent GnuPG, is exposed in the same way as age X25519 keys; RSA keys
of 3072 bits or more are a reasonable interim choice. Check yours with
"gpg --list-keys". See "Moving to post-quantum keys" in the user guide.`

func (a *App) pqCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "pq",
		Short: "Move an age store to post-quantum keys",
		Long: `Move a store from X25519 age keys to post-quantum (ML-KEM-768 + X25519) keys.

X25519 keys are no longer considered safe for long-term secrecy, and copies of
an encrypted store can be kept and decrypted later. New stores always use
post-quantum keys; these commands move an existing one.

One computer:      xpass pq switch
Several computers: "xpass pq keygen" on each, "xpass pq switch KEY..." on one,
                   then "xpass pq adopt KEY..." on the others.

Start with "xpass pq status", which says what to do next.`,
	}
	c.AddCommand(a.pqStatusCmd(), a.pqKeygenCmd(), a.pqSwitchCmd(), a.pqAdoptCmd())
	return c
}

// pqProfile returns the selected profile, which must use the age backend, and
// its key file.
func (a *App) pqProfile() (config.Profile, string, error) {
	p, err := config.GetProfile(a.Cfg, a.Profile)
	if err != nil {
		return p, "", fmt.Errorf("could not get profile: %w", err)
	}
	if p.Backend != "age" {
		return p, "", fmt.Errorf("profile %q uses the %s backend; this is for age stores.\n%s", a.Profile, p.Backend, gpgPQNote)
	}
	if !store.IsInitialized(p.DataDir) {
		return p, "", fmt.Errorf("no store found at %s; if it is synced, wait until the sync has finished", p.DataDir)
	}
	keyPath, err := config.ProfileKeyPath(a.Profile)
	return p, keyPath, err
}

// lockProfileAgents locks every agent that holds this profile's key, since it
// holds only the old identity and would otherwise keep answering for it.
func (a *App) lockProfileAgents(out io.Writer) {
	if !agent.Supported() {
		return
	}
	socks, err := agent.AllSockets()
	if err != nil {
		return
	}
	n := 0
	for _, s := range socks {
		rest, ok := strings.CutPrefix(filepath.Base(s), a.Profile+"-")
		pid, ok2 := strings.CutSuffix(rest, ".sock")
		if !ok || !ok2 || pid == "" || strings.Trim(pid, "0123456789") != "" {
			continue
		}
		if c := agent.NewClient(s); c != nil && c.Lock() == nil {
			n++
		}
	}
	if n > 0 {
		fmt.Fprintf(out, "Locked %d unlocked terminal%s of profile %q; unlock again afterwards.\n", n, plural(n, "", "s"), a.Profile)
	}
}

func checkPQList(rs []string) error {
	for i, r := range rs {
		if err := validateRecipient("age", r); err != nil {
			return err
		}
		if slices.Contains(rs[:i], r) {
			return fmt.Errorf("%s is listed twice", short(r))
		}
	}
	return nil
}

func (a *App) pqStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether the store uses post-quantum keys, and what to do next",
		Long: `Show whether the profile's recipients and its store use post-quantum keys, what
the migration has prepared on this computer, and the next step. Nothing is
decrypted, so it never asks for the passphrase.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			p, err := config.GetProfile(a.Cfg, a.Profile)
			if err != nil {
				return fmt.Errorf("could not get profile: %w", err)
			}
			if p.Backend != "age" {
				fmt.Fprintf(out, "Profile %q uses the %s backend.\n\n%s\n", a.Profile, p.Backend, gpgPQNote)
				return nil
			}
			keyPath, err := config.ProfileKeyPath(a.Profile)
			if err != nil {
				return err
			}

			tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
			row := func(k, v string) { fmt.Fprintf(tw, "%s\t%s\n", k, v) }
			row("Profile", a.Profile)

			npq := 0
			for _, r := range p.Recipients {
				if backend.IsPQRecipient(r) {
					npq++
				}
			}
			row("Recipients", fmt.Sprintf("%d post-quantum, %d X25519", npq, len(p.Recipients)-npq))

			storeState := "not found"
			storePQ := false
			if data, err := os.ReadFile(store.KeyFile(p.DataDir)); err == nil {
				switch q, x, o, err := backend.RecipientKinds(data); {
				case err != nil:
					storeState = "unreadable header: " + err.Error()
				case q > 0 && x == 0 && o == 0:
					storeState, storePQ = "post-quantum", true
				case x > 0 && q == 0 && o == 0:
					storeState = "X25519 (not post-quantum)"
				default:
					storeState = fmt.Sprintf("%d post-quantum, %d X25519, %d other", q, x, o)
				}
			}
			row("Store key", storeState)

			pending := backend.PendingExists(keyPath)
			if pending {
				row("Key file", keyPath+" (holds the old key and a new post-quantum key)")
			} else {
				row("Key file", keyPath)
			}
			retired := backend.RetiredKeyPath(keyPath)
			if _, err := os.Stat(retired); err == nil {
				row("Old key", retired+" (kept to open old backups)")
			}
			tw.Flush()

			cfgPQ := backend.AllPQ(p.Recipients)
			var next string
			switch {
			case cfgPQ && storePQ && pending:
				next = "The store has been switched; run `xpass pq switch` again to finish (it drops the old key from the key file)."
			case cfgPQ && storePQ:
				next = "Nothing to do: this profile uses post-quantum keys."
			case cfgPQ:
				next = "A switch was interrupted: run `xpass pq switch` again to finish it."
			case storePQ:
				next = "The store was switched on another computer: run `xpass pq adopt KEY...` here with the new recipient list."
			case pending && len(p.Recipients) == 1:
				next = "Your post-quantum key is ready: run `xpass pq switch`."
			case pending:
				next = "Your post-quantum key is ready. Once every recipient has run `xpass pq keygen`, one of you runs `xpass pq switch KEY...` with all their new public keys."
			case len(p.Recipients) == 1:
				next = "Run `xpass pq switch` to move this store to a post-quantum key."
			default:
				next = "Every recipient runs `xpass pq keygen` and shares the public key it prints; then one of you runs `xpass pq switch KEY...` with all of them."
			}
			fmt.Fprintf(out, "\n%s\n", next)
			return nil
		},
	}
}

func (a *App) pqKeygenCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "keygen",
		Short: "Add a post-quantum key next to the profile's current key",
		Long: `Add a new post-quantum key to the profile's key file, next to the current X25519
key, protected by the same passphrase, and print its public key. The store keeps
working as before; the new key is used once the store is switched with
"xpass pq switch". The key file as it was is kept as a copy.

Running it again just prints the public key.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			keyPath, err := config.ProfileKeyPath(a.Profile)
			if err != nil {
				return err
			}
			if p, ok := a.Cfg.Profiles[a.Profile]; ok && p.Backend != "age" {
				return fmt.Errorf("profile %q uses the %s backend.\n%s", a.Profile, p.Backend, gpgPQNote)
			}
			if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("no key for profile %q at %s; to create a new key use `xpass -p %s keygen`, which makes a post-quantum key", a.Profile, keyPath, a.Profile)
			}
			a.lockProfileAgents(cmd.OutOrStdout())
			mine, secret, created, err := backend.AddHybridIdentity(a.Profile, keyPath, a.Prompt.Passphrase)
			if err != nil {
				return err
			}
			_, legacy, _ := backend.RecipientsOf(secret)

			out := cmd.OutOrStdout()
			switch {
			case created:
				fmt.Fprintf(out, "Added a post-quantum key to %s.\n", keyPath)
				fmt.Fprintf(out, "The old key keeps working until the store is switched; a copy of the key file as it was is at %s.\n", backend.RetiredKeyPath(keyPath))
			case len(legacy) > 0:
				fmt.Fprintln(out, "The key file already holds a post-quantum key, waiting for the store to be switched.")
			default:
				fmt.Fprintln(out, "The key file already holds only a post-quantum key.")
			}
			fmt.Fprintf(out, "Public key (safe to share): %s\n", mine)
			return nil
		},
	}
}

func (a *App) pqSwitchCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "switch [RECIPIENT...]",
		Short: "Re-encrypt the store for post-quantum keys only",
		Long: `Move the store to post-quantum recipients: create this computer's post-quantum
key if needed, rotate the store key, and re-encrypt every entry for the new
recipients, then drop the old key from the key file.

With no arguments, a store whose only recipient is this computer moves to this
computer's new key. Otherwise list the post-quantum public key (age1pq1...) of
everyone who should keep access, your own included; each gets it from
"xpass pq keygen". Anyone not listed loses access to the store from now on.

Other computers then run "xpass pq adopt" with the same list. If it is
interrupted, run it again.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			force, _ := cmd.Flags().GetBool("force")
			return a.pqSwitch(cmd, args, force)
		},
	}
	c.Flags().BoolP("force", "f", false, "Do not ask for confirmation")
	return c
}

func (a *App) pqSwitch(cmd *cobra.Command, args []string, force bool) error {
	out := cmd.OutOrStdout()
	p, keyPath, err := a.pqProfile()
	if err != nil {
		return err
	}
	a.migrating = true
	cfgPQ, storePQ := backend.AllPQ(p.Recipients), storeIsPQ(p.DataDir)
	switch {
	case !cfgPQ && storePQ:
		return errors.New("the store was already switched to post-quantum keys, probably on another computer; run `xpass pq adopt KEY...` here instead")
	case cfgPQ && storePQ && len(args) == 0:
		// Done, possibly interrupted before the key file was finalized.
		done, err := backend.FinalizeHybrid(keyPath)
		if err != nil {
			return err
		}
		if done {
			fmt.Fprintf(out, "Finished: the key file of profile %q now holds only its post-quantum key.\n", a.Profile)
		} else {
			fmt.Fprintf(out, "Profile %q already uses post-quantum keys; nothing to do.\n", a.Profile)
		}
		return nil
	}
	if cfgPQ && storePQ {
		return fmt.Errorf("profile %q already uses post-quantum keys; change its recipients with `xpass recipients add` or `remove`", a.Profile)
	}
	if err := checkPQList(args); err != nil {
		return err
	}

	a.lockProfileAgents(out)
	mine, secret, created, err := backend.AddHybridIdentity(a.Profile, keyPath, a.Prompt.Passphrase)
	if err != nil {
		return err
	}
	a.unlockedSecret = secret
	defer func() { a.unlockedSecret = "" }()
	if created {
		// The public key is printed only where someone needs it: in the
		// error below when the list must be given.
		fmt.Fprintf(out, "Created a post-quantum key for profile %q.\n", a.Profile)
	}

	var next []string
	switch {
	case len(args) > 0:
		next = args
	case cfgPQ:
		next = p.Recipients // an interrupted switch: the config already lists them
	default:
		_, legacy, _ := backend.RecipientsOf(secret)
		if len(p.Recipients) != 1 || !slices.Contains(legacy, p.Recipients[0]) {
			return fmt.Errorf("profile %q has %d recipients, so list everyone who should keep access: each runs `xpass -p %s pq keygen` and shares the public key it prints, then run `xpass pq switch KEY...` with all of them, including yours:\n%s", a.Profile, len(p.Recipients), a.Profile, mine)
		}
		next = []string{mine}
	}
	if !slices.Contains(next, mine) {
		return fmt.Errorf("your own post-quantum key is not in the list, so you would lose access; add it:\n%s", mine)
	}

	msg := fmt.Sprintf("Move profile %q to post-quantum keys for %d recipient%s? This rotates the store key and re-encrypts every entry.", a.Profile, len(next), plural(len(next), "", "s"))
	if lost := len(p.Recipients) - len(next); !cfgPQ && lost > 0 {
		msg = fmt.Sprintf("%d of the %d current recipients will have no key in the new list and lose access. ", lost, len(p.Recipients)) + msg
	}
	if err := a.confirm(msg, force); err != nil {
		return err
	}
	if err := a.reencrypt(cmd, recipientChange{set: next, rotate: true, force: force}); err != nil {
		return err
	}
	if _, err := backend.FinalizeHybrid(keyPath); err != nil {
		return fmt.Errorf("the store was switched, but %w; run `xpass pq switch` again", err)
	}

	fmt.Fprintf(out, "Profile %q now uses post-quantum keys.\n", a.Profile)
	fmt.Fprintf(out, "Store key ID: %s\n", a.Cfg.Profiles[a.Profile].KeyID)
	if len(next) > 1 {
		fmt.Fprintln(out, "On the other computers, run `xpass pq adopt` with the same recipients, and compare the store key ID it shows with this one.")
	}
	fmt.Fprintf(out, "\n"+pqAfterNote+"\n", backend.RetiredKeyPath(keyPath))
	return nil
}

func (a *App) pqAdoptCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "adopt RECIPIENT...",
		Short: "Use a store that was switched to post-quantum keys on another computer",
		Long: `After "xpass pq switch" ran on another computer, bring this computer's profile in
line with it: check that this computer's post-quantum key (from "xpass pq
keygen") opens the store, record the new recipients and store key ID, and drop
the old key from the key file. List the same recipients as the switch did.

It shows the new store key ID; compare it with the one the switch printed, or
pass it with --key-id.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			keyID, _ := cmd.Flags().GetString("key-id")
			return a.pqAdopt(cmd, args, keyID)
		},
	}
	c.Flags().String("key-id", "", "the store key ID printed by `xpass pq switch`, instead of confirming it")
	return c
}

func (a *App) pqAdopt(cmd *cobra.Command, args []string, keyID string) error {
	out := cmd.OutOrStdout()
	p, keyPath, err := a.pqProfile()
	if err != nil {
		return err
	}
	a.migrating = true
	if !storeIsPQ(p.DataDir) {
		return fmt.Errorf("the store at %s still uses X25519 keys: it has not been switched yet, or the sync has not finished; run `xpass pq switch` on one computer first", p.DataDir)
	}
	if backend.AllPQ(p.Recipients) && len(args) == 0 {
		done, err := backend.FinalizeHybrid(keyPath)
		if err != nil {
			return err
		}
		if done {
			fmt.Fprintf(out, "Finished: the key file of profile %q now holds only its post-quantum key.\n", a.Profile)
		} else {
			fmt.Fprintf(out, "Profile %q already uses post-quantum keys; nothing to do.\n", a.Profile)
		}
		return nil
	}
	if len(args) == 0 {
		return errors.New("list the store's new recipients (the same post-quantum public keys `xpass pq switch` was given)")
	}
	if err := checkPQList(args); err != nil {
		return err
	}

	a.lockProfileAgents(out)
	mine, secret, created, err := backend.AddHybridIdentity(a.Profile, keyPath, a.Prompt.Passphrase)
	if err != nil {
		return err
	}
	if created || !slices.Contains(args, mine) {
		return fmt.Errorf("this computer's post-quantum key is not among the store's recipients. Ask someone who can open the store to run `xpass recipients add` with it, then run `xpass pq adopt` again with it added to the list. Public key (safe to share):\n%s", mine)
	}

	b, err := backend.NewAgeBackendFromSecret(secret)
	if err != nil {
		return err
	}
	s := store.NewStore(b, p.DataDir, args)
	s.OnWait = func() { fmt.Fprintln(a.Err, "waiting for another xpass process to finish...") }
	if err := s.Lock(false); err != nil {
		return err
	}
	defer s.Unlock()
	if err := s.Load(); err != nil {
		return fmt.Errorf("cannot open the store at %s with this computer's post-quantum key (was it in the list given to `xpass pq switch`?): %w", p.DataDir, err)
	}
	newID := s.KeyID()

	switch {
	case keyID != "" && keyID != newID:
		return fmt.Errorf("the store key ID is %s, not %s: this is not the store that was switched, or it was replaced; nothing was changed", newID, keyID)
	case keyID == "":
		ok, err := a.Prompt.Confirm(fmt.Sprintf("The store key ID is now %s. Does it match the one `xpass pq switch` printed?", newID))
		if errors.Is(err, prompt.ErrNotInteractive) {
			return fmt.Errorf("the store key ID is %s; without a terminal, pass it with --key-id after checking it against the one `xpass pq switch` printed", newID)
		}
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("aborted; nothing was changed. If the IDs differ, you are not looking at the store that was switched")
		}
	}

	cfg, err := config.Update(func(c *config.Config) error {
		cur, ok := c.Profiles[a.Profile]
		if !ok {
			return fmt.Errorf("profile %q disappeared from the config", a.Profile)
		}
		cur.Recipients, cur.KeyID, cur.NextKeyID = args, newID, ""
		if !s.Legacy() {
			cur.Recipients, cur.RosterGen = s.Recipients(), s.Gen()
		}
		c.Profiles[a.Profile] = cur
		return nil
	})
	if err != nil {
		return err
	}
	a.Cfg = cfg
	if _, err := backend.FinalizeHybrid(keyPath); err != nil {
		return fmt.Errorf("the profile was updated, but %w; run `xpass pq adopt` again", err)
	}

	fmt.Fprintf(out, "Profile %q now uses post-quantum keys.\nStore key ID: %s\n", a.Profile, newID)
	fmt.Fprintf(out, "\n"+pqAfterNote+"\n", backend.RetiredKeyPath(keyPath))
	return nil
}
