package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/pdvcs/xpass/internal/agent"
	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

func (a *App) infoCmd() *cobra.Command {
	var check, backup, allProfiles bool
	var paths string
	c := &cobra.Command{
		Use:   "info",
		Short: "Show the active profile and where its files are",
		Long: `Show which profile xpass is using, why, and where its config, key, local
state and store live. Nothing is decrypted, so it never asks for a passphrase.

With --check it also opens the store (which may ask for the passphrase unless
this terminal is unlocked) and verifies the store key and the entries' names.

With --backup it lists what to back up (the key file, the store, and the
optional config), with sizes and a warning for anything that is missing or
not protected by a passphrase. --paths prints just the paths, one per line,
for tar -T - or similar: --paths=key, --paths=store or --paths=config select
one group, and --paths alone prints them all. It fails if a key file is
missing or has no passphrase. --all-profiles covers every profile.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pathsSet := cmd.Flags().Changed("paths")
			switch {
			case backup && check:
				return errors.New("--backup and --check cannot be combined")
			case !backup && (pathsSet || allProfiles):
				return errors.New("--paths and --all-profiles need --backup")
			case pathsSet && !validSelector(paths):
				return fmt.Errorf("unknown --paths value %q: use key, store or config (or no value for all)", paths)
			case backup:
				return a.infoBackup(cmd.OutOrStdout(), cmd.ErrOrStderr(), allProfiles, paths, pathsSet)
			}
			return a.info(cmd, check)
		},
	}
	c.Flags().BoolVar(&check, "check", false, "open the store and verify it (may ask for the passphrase)")
	c.Flags().BoolVar(&backup, "backup", false, "list what to back up")
	c.Flags().StringVar(&paths, "paths", "", "with --backup: print only paths, one per line (key, store or config; default all)")
	c.Flags().Lookup("paths").NoOptDefVal = selAll
	c.Flags().BoolVar(&allProfiles, "all-profiles", false, "with --backup: cover every profile")
	return c
}

func (a *App) profileReason() string {
	switch a.profileSource {
	case "-p":
		return "chosen with -p"
	case "default_profile":
		return "default_profile in the config"
	case "only":
		return "the only profile in the config"
	}
	return "fallback: no -p and no default_profile"
}

func (a *App) info(cmd *cobra.Command, check bool) error {
	out := cmd.OutOrStdout()
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	row := func(k, v string) { fmt.Fprintf(tw, "%s\t%s\n", k, v) }

	row("Profile", fmt.Sprintf("%s (%s)", a.Profile, a.profileReason()))
	if cfgDir, err := config.ConfigDir(); err == nil {
		path := filepath.Join(cfgDir, "config.toml")
		if _, err := os.Stat(path); err != nil {
			path += " (not found)"
		}
		row("Config", path)
	}

	var notFound error
	p, err := config.GetProfile(a.Cfg, a.Profile)
	if err != nil {
		notFound = fmt.Errorf("could not get profile: %w", err)
	} else {
		a.infoProfile(row, p)
	}
	if shell := os.Getenv("XPASS_SHELL"); shell != "" && shell != a.Profile {
		row("Note", fmt.Sprintf("this is an xpass shell for profile %q", shell))
	}
	row("Other profiles", a.otherProfiles())
	tw.Flush()
	if notFound != nil {
		return notFound
	}
	if !check {
		return nil
	}
	return a.infoCheck(out)
}

func (a *App) infoProfile(row func(k, v string), p config.Profile) {
	row("Backend", p.Backend)
	for _, bad := range recipientProblems(p) {
		row("Problem", bad)
	}
	switch len(p.Recipients) {
	case 0:
		row("Recipients", "none")
	default:
		for i, r := range p.Recipients {
			k := ""
			if i == 0 {
				k = "Recipients"
			}
			// `xpass recipients` prints the keys in full
			row(k, recipientLabel(p.Backend, r))
		}
	}
	if p.Backend == "age" && len(p.Recipients) > 0 {
		if backend.AllPQ(p.Recipients) {
			row("Key type", "post-quantum (ML-KEM-768 + X25519)")
		} else {
			row("Key type", "X25519, not post-quantum: see `xpass pq status`")
		}
	}

	storeDesc := p.DataDir
	switch fi, err := os.Stat(p.DataDir); {
	case err != nil || !fi.IsDir():
		storeDesc += " (not found)"
	case !store.IsInitialized(p.DataDir):
		storeDesc += " (no store here yet: a sync may still be running)"
	default:
		a.warnIfDataDirOpen(p.DataDir)
		if n, err := store.CountObjects(p.DataDir); err == nil {
			storeDesc += fmt.Sprintf(" (%d object%s)", n, plural(n, "", "s"))
		}
	}
	row("Store", storeDesc)

	switch {
	case p.KeyID == "":
		row("Store key", "not pinned yet (recorded on next use)")
	default:
		row("Store key", p.KeyID+" (pinned on this computer)")
	}
	if p.NextKeyID != "" {
		row("", "key rotation in progress: "+p.NextKeyID+" is also accepted")
	}

	switch p.Backend {
	case "age":
		keyPath, err := config.ProfileKeyPath(a.Profile)
		if err == nil {
			desc := keyPath
			switch prot, err := backend.KeyFileProtected(keyPath); {
			case errors.Is(err, os.ErrNotExist):
				desc += " (missing: restore it from your backup)"
			case err != nil:
				desc += " (unreadable: " + err.Error() + ")"
			case prot:
				desc += " (passphrase-protected)"
			default:
				desc += " (plain age identity, not passphrase-protected)"
			}
			row("Key file", desc)
		}
	case "gpg":
		prog := p.GPGProgram
		if prog == "" {
			prog = "gpg"
		}
		row("GPG program", prog)
	}

	if sp, err := config.StatePath(a.Profile); err == nil {
		desc := sp
		if _, err := os.Stat(sp); err != nil {
			desc += " (none yet)"
		}
		row("State file", desc)
	}

	prompt := a.Cfg.Prompt
	if prompt == "" {
		prompt = "terminal"
	}
	row("Prompt", prompt)

	switch {
	case p.Backend == "gpg":
		row("Unlocked", "n/a (gpg uses gpg-agent)")
	case !agent.Supported():
		row("Unlocked", "not supported on this platform")
	default:
		if st, ok := a.agentStatus(); ok {
			row("Unlocked", "yes, "+describeExpiry(st))
		} else {
			row("Unlocked", "no")
		}
	}
}

func (a *App) otherProfiles() string {
	var names []string
	for n := range a.Cfg.Profiles {
		if n != a.Profile {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	sort.Strings(names)
	for i, n := range names {
		if n == a.Cfg.DefaultProfile {
			names[i] += " (default_profile)"
		}
	}
	return strings.Join(names, ", ")
}

// infoCheck opens the store and reports on it. It decrypts the store key and
// entry names, never entry contents.
func (a *App) infoCheck(out io.Writer) error {
	s, err := a.store()
	if err != nil {
		return fmt.Errorf("check failed: %w", err)
	}
	paths, unreadable, err := s.List()
	if err != nil {
		return fmt.Errorf("check failed: %w", err)
	}
	missing, err := s.ReportMissing()
	if err != nil {
		return fmt.Errorf("check failed: %w", err)
	}
	fmt.Fprintln(out)
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintf(tw, "Check\tstore key decrypted, matches key_id %s\n", s.KeyID())
	fmt.Fprintf(tw, "\t%s\n", a.infoCheckKeyHolder(s.Recipients()))
	fmt.Fprintf(tw, "\t%d entr%s, %d unreadable object%s, %d entr%s missing since last seen\n",
		len(paths), plural(len(paths), "y", "ies"),
		len(unreadable), plural(len(unreadable), "", "s"),
		len(missing), plural(len(missing), "y", "ies"))
	tw.Flush()
	if len(unreadable) > 0 {
		fmt.Fprintln(out, "\nUnreadable objects are corrupt, foreign or tampered with; \"xpass prune\" deletes them.")
	}
	if len(missing) > 0 {
		fmt.Fprintf(out, "\nSeen before on this computer but gone from the store: %s\n"+
			"They were deleted elsewhere, or removed by someone with access to the store folder.\n", preview(missing, 5))
	}
	return nil
}

// infoCheckKeyHolder says whether the key in this computer's key file is one
// the store encrypts new entries to. If it is not, entries written from here
// on cannot be read with this key. Nothing is asked: it uses the identity
// that opening the store already unlocked, if there is one in memory.
func (a *App) infoCheckKeyHolder(recipients []string) string {
	type loaded interface {
		LoadedRecipients() (pq, legacy []string, ok bool)
	}
	l, isAge := a.lastBackend.(loaded)
	if !isAge {
		return "your key is a recipient: not checked (this backend has no key file)"
	}
	pq, legacy, ok := l.LoadedRecipients()
	if !ok {
		return "your key is a recipient: not checked (a terminal unlocked with `xpass unlock` decrypts without loading the key here; run this where it is locked)"
	}
	for _, mine := range append(pq, legacy...) {
		if slices.Contains(recipients, mine) {
			return "your key is a recipient of the store: " + fingerprint("age", mine)
		}
	}
	return "WARNING: none of the keys in your key file is a recipient of this store, so entries written from here cannot be read with it; " +
		"check the recipients in config.toml (`xpass recipients --fingerprints`)"
}
