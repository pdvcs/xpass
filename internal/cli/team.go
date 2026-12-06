package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/fsutil"
	"github.com/pdvcs/xpass/internal/invite"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

const maxInviteExpiry = 7 * 24 * time.Hour

func (a *App) teamCmd() *cobra.Command {
	team := &cobra.Command{
		Use:   "team",
		Short: "List the members of a shared store, invite and remove them",
		Long: `List who can open the store. The list is kept inside the store's encrypted
key file, so every member's computer follows additions and removals made on
another one.

To add someone: "xpass team invite NAME" prints a one-time code; they run
"xpass join -d FOLDER" and type it; then "xpass team approve" adds them.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}
			if err := s.Load(); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			be := a.backendName()
			if s.Legacy() {
				for _, r := range s.Recipients() {
					fmt.Fprintln(out, recipientLabel(be, r))
				}
				fmt.Fprintln(out, "\nThis store does not keep its own member list yet. The next change of members (such as `xpass team approve` or `xpass recipients add`) adds one.")
				return nil
			}
			for _, m := range s.Members() {
				name := m.Name
				if name == "" {
					name = "(no name)"
				}
				added := ""
				if t, err := time.Parse(time.RFC3339, m.Added); err == nil {
					added = "  added " + t.Local().Format("2006-01-02")
				}
				fmt.Fprintf(out, "%-20s %s%s\n", name, recipientLabel(be, m.Recipient), added)
			}
			return nil
		},
	}
	team.AddCommand(a.teamInviteCmd(), a.teamInvitesCmd(), a.teamApproveCmd(), a.teamRemoveCmd(), a.teamAcceptCmd())
	return team
}

// backendName is the active profile's backend, or "age" if it cannot be read.
func (a *App) backendName() string {
	if p, err := config.GetProfile(a.Cfg, a.Profile); err == nil {
		return p.Backend
	}
	return "age"
}

func (a *App) teamRemoveCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "remove NAME|KEY...",
		Short: "Remove members by name or public key (rotates the store key)",
		Long:  "Remove members, named as `xpass team` lists them or by public key.\n\n" + revocationNote,
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			force, _ := cmd.Flags().GetBool("force")
			s, err := a.storeExclusive()
			if err != nil {
				return err
			}
			if err := s.Load(); err != nil {
				return err
			}
			var remove, labels []string
			for _, arg := range args {
				m, err := findMember(s, arg)
				if err != nil {
					return err
				}
				remove = append(remove, m.Recipient)
				labels = append(labels, memberLabel(a.backendName(), m))
			}
			if err := a.confirm(fmt.Sprintf("Remove %s? This rotates the store key and re-encrypts every entry.", strings.Join(labels, ", ")), force); err != nil {
				return err
			}
			if err := a.reencryptStore(cmd, s, recipientChange{remove: remove, rotate: true, force: force}); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Also take away their access to the shared folder, and change the passwords that matter: they can still read any copy they already have.")
			return nil
		},
	}
	c.Flags().BoolP("force", "f", false, "Do not ask for confirmation")
	return c
}

// findMember finds a member by public key or by name (case-insensitive).
func findMember(s *store.Store, arg string) (store.Member, error) {
	ms := s.Members()
	if s.Legacy() {
		for _, r := range s.Recipients() {
			ms = append(ms, store.Member{Recipient: r})
		}
	}
	var found []store.Member
	for _, m := range ms {
		if m.Recipient == arg || (m.Name != "" && strings.EqualFold(m.Name, arg)) {
			found = append(found, m)
		}
	}
	switch len(found) {
	case 0:
		return store.Member{}, fmt.Errorf("%s is not a member; `xpass team` lists them", short(arg))
	case 1:
		return found[0], nil
	}
	return store.Member{}, fmt.Errorf("more than one member is called %q; give the public key instead", arg)
}

func (a *App) teamAcceptCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "accept",
		Short: "Review a change of members that needs your confirmation",
		Long: `When another member replaced the store key (for example by removing someone)
and the new member list includes someone this computer has not seen, commands
without a terminal stop. Run this in a terminal to see the change and accept
or refuse it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}
			if err := s.Load(); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Profile %q is up to date with the store's member list.\n", a.Profile)
			return nil
		},
	}
}

// pendingInvite is an invite this computer made, kept locally until it is
// approved, expires or is withdrawn. Secret is the stretched code: it lets
// approve read the requests without the code being typed again.
type pendingInvite struct {
	Name    string    `json:"name"`
	Secret  string    `json:"secret"`
	Expires time.Time `json:"expires"`
}

func (p pendingInvite) keys() (invite.Keys, error) {
	secret, err := hex.DecodeString(p.Secret)
	if err != nil {
		return invite.Keys{}, fmt.Errorf("damaged invite state: %w", err)
	}
	return invite.Derive(secret)
}

func invitesPath(profile string) (string, error) {
	dir, err := config.ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state", profile+".invites.json"), nil
}

func loadInvites(profile string) ([]pendingInvite, error) {
	path, err := invitesPath(profile)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []pendingInvite
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

func saveInvites(profile string, invs []pendingInvite) error {
	path, err := invitesPath(profile)
	if err != nil {
		return err
	}
	if len(invs) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(invs, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data)
}

// validMemberName checks a name given to `team invite`.
func validMemberName(name string) error {
	if strings.TrimSpace(name) != name || name == "" {
		return errors.New("give a name without leading or trailing spaces")
	}
	if len(name) > 64 {
		return errors.New("the name is too long (at most 64 bytes)")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("the name must not contain control characters")
		}
	}
	return nil
}

// requireAge refuses team invites on profiles that do not use age.
func (a *App) requireAge(p config.Profile) error {
	if p.Backend != "age" {
		return fmt.Errorf("invites need the age backend; profile %q uses %s, so add members with `xpass recipients add`", a.Profile, p.Backend)
	}
	return nil
}

func (a *App) teamInviteCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "invite NAME",
		Short: "Make a one-time code that lets someone join this store",
		Long: `Make a one-time invite code for a new member. NAME is how they will be listed.

Send them the code privately (it is usable once, until it expires). They run
"xpass join -d FOLDER" with the synced store folder and type the code. Once the
folder has synced, run "xpass team approve" to add them.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := validMemberName(name); err != nil {
				return err
			}
			expiry, _ := cmd.Flags().GetDuration("expires")
			if expiry < time.Minute || expiry > maxInviteExpiry {
				return fmt.Errorf("--expires must be between 1m and %s", maxInviteExpiry)
			}
			p, err := config.GetProfile(a.Cfg, a.Profile)
			if err != nil {
				return err
			}
			if err := a.requireAge(p); err != nil {
				return err
			}
			invs, err := loadInvites(a.Profile)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(invs, func(i pendingInvite) bool { return strings.EqualFold(i.Name, name) }) {
				return fmt.Errorf("there is already an invite for %s; withdraw it first with `xpass team invites --cancel %s`", name, name)
			}

			s, err := a.store()
			if err != nil {
				return err
			}
			if err := s.Load(); err != nil {
				return err
			}

			code, err := invite.New()
			if err != nil {
				return err
			}
			secret, err := invite.Stretch(code)
			if err != nil {
				return err
			}
			keys, err := invite.Derive(secret)
			if err != nil {
				return err
			}
			expires := time.Now().Add(expiry).Truncate(time.Second)
			if err := keys.WriteInvite(p.DataDir, s.KeyID(), expires); err != nil {
				return err
			}
			invs = append(invs, pendingInvite{Name: name, Secret: hex.EncodeToString(secret), Expires: expires})
			if err := saveInvites(a.Profile, invs); err != nil {
				keys.Remove(p.DataDir)
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Invite code for %s (usable once, until %s):\n\n    %s\n\n", name, expires.Local().Format("2006-01-02 15:04"), code)
			fmt.Fprintf(out, "Send it to %s privately, for example in a direct message or on a call. Once the store folder has synced to their computer, they run:\n\n", name)
			fmt.Fprintf(out, "    xpass -p %s join -d <their path to the store folder>\n\n", a.Profile)
			fmt.Fprintf(out, "and type the code. Then run `xpass team approve` here.\n")
			return nil
		},
	}
	c.Flags().Duration("expires", 24*time.Hour, "how long the code can be used")
	return c
}

func (a *App) teamInvitesCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "invites",
		Short: "List the invites made on this computer, or withdraw one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := config.GetProfile(a.Cfg, a.Profile)
			if err != nil {
				return err
			}
			invs, err := loadInvites(a.Profile)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if cancel, _ := cmd.Flags().GetString("cancel"); cancel != "" {
				i := slices.IndexFunc(invs, func(i pendingInvite) bool { return strings.EqualFold(i.Name, cancel) })
				if i < 0 {
					return fmt.Errorf("no invite for %s", cancel)
				}
				if keys, err := invs[i].keys(); err == nil {
					if err := keys.Remove(p.DataDir); err != nil {
						return err
					}
				}
				name := invs[i].Name
				if err := saveInvites(a.Profile, slices.Delete(invs, i, i+1)); err != nil {
					return err
				}
				fmt.Fprintf(out, "Withdrew the invite for %s; the code no longer works.\n", name)
				return nil
			}
			if len(invs) == 0 {
				fmt.Fprintln(out, "No pending invites.")
				return nil
			}
			for _, inv := range invs {
				status := "waiting for them to join"
				if keys, err := inv.keys(); err == nil {
					if rs, err := keys.Requests(p.DataDir); err == nil && len(rs) > 0 {
						status = "answered: run `xpass team approve`"
					}
				}
				if time.Now().After(inv.Expires) {
					status = "expired"
				}
				fmt.Fprintf(out, "%-20s until %s  %s\n", inv.Name, inv.Expires.Local().Format("2006-01-02 15:04"), status)
			}
			return nil
		},
	}
	c.Flags().String("cancel", "", "withdraw the invite for this name")
	return c
}

func (a *App) teamApproveCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "approve",
		Short: "Add the people who answered your invites",
		Long: `Add everyone who answered an invite made on this computer with "xpass team
invite". Each is shown with the end of their public key and confirmed.

If a code was answered from two different keys, it has leaked: the invite is
withdrawn and nobody is added for it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			force, _ := cmd.Flags().GetBool("force")
			return a.teamApprove(cmd, force)
		},
	}
	c.Flags().BoolP("force", "f", false, "Do not ask for confirmation")
	return c
}

func (a *App) teamApprove(cmd *cobra.Command, force bool) error {
	out := cmd.OutOrStdout()
	p, err := config.GetProfile(a.Cfg, a.Profile)
	if err != nil {
		return err
	}
	if err := a.requireAge(p); err != nil {
		return err
	}
	invs, err := loadInvites(a.Profile)
	if err != nil {
		return err
	}
	if len(invs) == 0 {
		fmt.Fprintln(out, "No pending invites. Make one with `xpass team invite NAME`.")
		return nil
	}
	s, err := a.storeExclusive()
	if err != nil {
		return err
	}
	if err := s.Load(); err != nil {
		return err
	}

	var (
		keep    []pendingInvite // still pending afterwards
		done    []invite.Keys   // to clean up once the change is made
		add     []string
		names   = map[string]string{}
		leaked  []string
		cleanup []invite.Keys // to clean up whatever happens
	)
	for _, inv := range invs {
		keys, err := inv.keys()
		if err != nil {
			return err
		}
		if time.Now().After(inv.Expires) {
			fmt.Fprintf(out, "The invite for %s expired; it was withdrawn.\n", inv.Name)
			cleanup = append(cleanup, keys)
			continue
		}
		rs, err := keys.Requests(p.DataDir)
		if err != nil {
			return err
		}
		switch {
		case len(rs) == 0:
			fmt.Fprintf(out, "%s has not answered yet (or the folder has not synced).\n", inv.Name)
			keep = append(keep, inv)
			continue
		case len(rs) > 1:
			leaked = append(leaked, inv.Name)
			cleanup = append(cleanup, keys)
			continue
		}
		r := rs[0]
		if err := validateRecipient(p.Backend, r); err != nil {
			fmt.Fprintf(a.Err, "The answer to the invite for %s is not usable (%v); the invite was withdrawn.\n", inv.Name, err)
			cleanup = append(cleanup, keys)
			continue
		}
		if slices.Contains(s.Recipients(), r) {
			fmt.Fprintf(out, "%s (%s) is already a member.\n", inv.Name, recipientLabel(p.Backend, r))
			cleanup = append(cleanup, keys)
			continue
		}
		if err := a.confirm(fmt.Sprintf("Add %s (%s) to profile %q? They will be able to read and change every entry.", inv.Name, recipientLabel(p.Backend, r), a.Profile), force); err != nil {
			fmt.Fprintf(out, "%s was not added (%v); the invite stays open (`xpass team invites --cancel %s` withdraws it).\n", inv.Name, err, inv.Name)
			keep = append(keep, inv)
			continue
		}
		add = append(add, r)
		names[r] = inv.Name
		done = append(done, keys)
	}

	if len(add) > 0 {
		if err := a.reencryptStore(cmd, s, recipientChange{add: add, names: names, force: force}); err != nil {
			// Keep the approved invites so approve can be run again.
			for _, inv := range invs {
				if keys, err := inv.keys(); err == nil && slices.ContainsFunc(done, func(k invite.Keys) bool { return k.ID == keys.ID }) {
					keep = append(keep, inv)
				}
			}
			done = nil
			if serr := a.finishInvites(p.DataDir, keep, cleanup); serr != nil {
				return errors.Join(err, serr)
			}
			return err
		}
		for _, r := range add {
			fmt.Fprintf(out, "Added %s. Once the folder has synced, their `xpass join` finishes.\n", names[r])
		}
	}
	if err := a.finishInvites(p.DataDir, keep, append(cleanup, done...)); err != nil {
		return err
	}
	if len(leaked) > 0 {
		return fmt.Errorf("the code for %s was used from more than one key, so it has leaked. The invite was withdrawn and nobody was added for it; make a new one with `xpass team invite` and send it more privately", strings.Join(leaked, ", "))
	}
	return nil
}

// finishInvites saves the invites still pending and removes the files of the
// others from the folder.
func (a *App) finishInvites(dataDir string, keep []pendingInvite, remove []invite.Keys) error {
	var errs []error
	for _, k := range remove {
		errs = append(errs, k.Remove(dataDir))
	}
	errs = append(errs, saveInvites(a.Profile, keep))
	return errors.Join(errs...)
}
