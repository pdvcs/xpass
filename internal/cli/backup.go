package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/store"
)

// What `xpass info --backup` tells people to keep, in order of importance.
const (
	tierMust     = "Must keep"
	tierIfExists = "Keep if present"
	tierOptional = "Optional"
)

// The selectors of `--paths`.
const (
	selAll    = "all"
	selKey    = "key"
	selStore  = "store"
	selConfig = "config"
)

func validSelector(s string) bool {
	switch s {
	case selAll, selKey, selStore, selConfig:
		return true
	}
	return false
}

// backupItem is one thing worth backing up.
type backupItem struct {
	tier   string
	kind   string // selKey, selStore or selConfig
	label  string
	path   string // empty when there is no file (a gpg key)
	detail string
	// problem is set when a backup of this item cannot be relied on: the file
	// is missing or unreadable, or a key is not protected by a passphrase.
	problem string
}

// backupPlan lists what to back up for one profile. Nothing is decrypted.
// Optional files that do not exist are left out; the key file and the store
// are always listed, with a problem if they are missing.
func backupPlan(cfg *config.Config, name string) ([]backupItem, error) {
	p, err := config.GetProfile(cfg, name)
	if err != nil {
		return nil, fmt.Errorf("could not get profile: %w", err)
	}
	var items []backupItem

	switch p.Backend {
	case "age":
		keyPath, err := config.ProfileKeyPath(name)
		if err != nil {
			return nil, err
		}
		items = append(items, keyItem(tierMust, "Key file", keyPath))
		for _, extra := range []struct{ label, path, why string }{
			{"Old key", backend.RetiredKeyPath(keyPath), "opens backups made before the move to post-quantum keys"},
			{"Pending key", backend.PendingKeyPath(keyPath), "a move to post-quantum keys is unfinished"},
		} {
			if _, err := os.Stat(extra.path); err != nil {
				continue
			}
			it := keyItem(tierIfExists, extra.label, extra.path)
			it.detail = extra.why + "; " + it.detail
			items = append(items, it)
		}
	default:
		items = append(items, backupItem{
			tier: tierMust, kind: selKey, label: "GnuPG key",
			detail: "xpass has no key file for a gpg profile: back up your GnuPG secret key the way you normally would",
		})
	}

	items = append(items, storeItem(p.DataDir))

	if cfgDir, err := config.ConfigDir(); err == nil {
		path := filepath.Join(cfgDir, "config.toml")
		if fi, err := os.Stat(path); err == nil {
			items = append(items, backupItem{
				tier: tierOptional, kind: selConfig, label: "Config", path: path,
				detail: byteSize(fi.Size()) + ", saves re-typing the profile settings",
			})
		}
	}
	return items, nil
}

func keyItem(tier, label, path string) backupItem {
	it := backupItem{tier: tier, kind: selKey, label: label, path: path}
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			it.problem = "missing: restore it from an earlier backup, there is nothing to back up here"
		} else {
			it.problem = "unreadable: " + err.Error()
		}
		return it
	}
	size := byteSize(fi.Size())
	switch prot, err := backend.KeyFileProtected(path); {
	case err != nil:
		it.problem = "unreadable: " + err.Error()
	case prot:
		it.detail = size + ", passphrase-protected"
	default:
		it.detail = size
		it.problem = "not passphrase-protected: run `xpass passwd` first, or anyone who gets the backup can open your store"
	}
	return it
}

func storeItem(dir string) backupItem {
	it := backupItem{tier: tierMust, kind: selStore, label: "Store", path: dir}
	switch fi, err := os.Stat(dir); {
	case err != nil || !fi.IsDir():
		it.problem = "not found"
		return it
	case !store.IsInitialized(dir):
		it.problem = "no store here yet: a sync may still be running"
		return it
	}
	n, _ := store.CountObjects(dir)
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	it.detail = fmt.Sprintf("%d object%s, %s", n, plural(n, "", "s"), byteSize(total))
	return it
}

func byteSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGT"[exp])
}

// profilesForBackup is the active profile, or all of them with --all-profiles.
func (a *App) profilesForBackup(all bool) []string {
	if !all {
		return []string{a.Profile}
	}
	names := make([]string, 0, len(a.Cfg.Profiles))
	for n := range a.Cfg.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// infoBackup implements `xpass info --backup`. sel is "" for the readable
// report, or a selector for `--paths`.
func (a *App) infoBackup(out, errOut io.Writer, allProfiles bool, pathsSel string, paths bool) error {
	names := a.profilesForBackup(allProfiles)
	if len(names) == 0 {
		return errors.New("no profiles in the config")
	}
	plans := make(map[string][]backupItem, len(names))
	for _, n := range names {
		plan, err := backupPlan(a.Cfg, n)
		if err != nil {
			return fmt.Errorf("profile %s: %w", n, err)
		}
		plans[n] = plan
	}
	if paths {
		return printBackupPaths(out, errOut, names, plans, pathsSel)
	}
	return printBackupReport(out, names, plans)
}

func printBackupPaths(out, errOut io.Writer, names []string, plans map[string][]backupItem, sel string) error {
	seen := map[string]bool{}
	var lines []string
	for _, n := range names {
		for _, it := range plans[n] {
			if sel != selAll && it.kind != sel {
				continue
			}
			if it.problem != "" {
				return fmt.Errorf("profile %s: %s: %s", n, strings.ToLower(it.label), it.problem)
			}
			if it.path == "" {
				fmt.Fprintf(errOut, "note: profile %s: %s\n", n, it.detail)
				continue
			}
			if seen[it.path] {
				continue
			}
			seen[it.path] = true
			lines = append(lines, it.path)
		}
	}
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
	return nil
}

func printBackupReport(out io.Writer, names []string, plans map[string][]backupItem) error {
	shownConfig := false
	for i, n := range names {
		if i > 0 {
			fmt.Fprintln(out)
		}
		fmt.Fprintf(out, "Back up (profile: %s)\n", n)
		tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
		firstGroup := true
		for _, tier := range []string{tierMust, tierIfExists, tierOptional} {
			var group []backupItem
			for _, it := range plans[n] {
				if it.tier != tier || (it.kind == selConfig && shownConfig) {
					continue
				}
				group = append(group, it)
			}
			if len(group) == 0 {
				continue
			}
			if !firstGroup {
				fmt.Fprintln(tw)
			}
			firstGroup = false
			fmt.Fprintln(tw, tier)
			for _, it := range group {
				if it.kind == selConfig {
					shownConfig = true
				}
				desc := it.detail
				if it.problem != "" {
					desc = "(" + it.problem + ")"
				}
				if it.path == "" {
					fmt.Fprintf(tw, "  %s\t%s\n", it.label, desc)
					continue
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", it.label, it.path, desc)
			}
			if tier == tierMust && hasKeyFile(plans[n]) {
				fmt.Fprintf(tw, "  Passphrase\tnot stored anywhere: keep it apart from the key file\n")
			}
		}
		fmt.Fprintln(tw)
		fmt.Fprintf(tw, "Not needed\tstate/%s.json, and invites or join files in state/: local to this computer\n", n)
		tw.Flush()
	}
	fmt.Fprintln(out, "\nFor a list to feed to tar: xpass info --backup --paths[=key|store|config]")
	return nil
}

func hasKeyFile(items []backupItem) bool {
	for _, it := range items {
		if it.kind == selKey && it.path != "" {
			return true
		}
	}
	return false
}
