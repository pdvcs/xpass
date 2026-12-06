package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/pdvcs/xpass/internal/store"
)

// checkKey runs each time the store key is decrypted. It compares the key's
// fingerprint with the one recorded for the profile (recording it the first
// time) and follows the member list kept in the key file:
//
//   - Same key, newer member list: someone added a member. Only a holder of
//     the store key can write that, so it is taken over and reported.
//   - Different key whose file carries the recorded key: a rotation (such as
//     a removal) by someone who held the old key. Taken over; if it adds
//     someone this computer has not seen, the user is asked first, because a
//     removed member also knows the old key.
//   - A member list older than one seen before: an old key file was put back.
//     Refused.
//   - Anything else: the key file was replaced. Refused, as before.
func (a *App) checkKey(p config.Profile, info store.KeyInfo) error {
	// A recipient in config.toml that does not parse (a stray character, say)
	// is harmless when the store keeps its own member list: that list is used
	// and the config is repaired below. A store without one has nothing else
	// to go by, so stop with a clear message before anything is encrypted.
	bad := recipientProblems(p)
	if len(bad) > 0 && info.Legacy {
		return fmt.Errorf("the recipients of profile %q in config.toml are not valid: %s. This store keeps no member list of its own, so xpass cannot repair them: put back the correct public keys (a member's `xpass recipients` prints them) or restore config.toml from a backup", a.Profile, strings.Join(bad, "; "))
	}
	next := p
	rotated := false
	switch {
	case p.KeyID == "":
		// First use on this computer: remember the key's fingerprint.
		next.KeyID = info.ID
	case info.ID == p.KeyID:
	case p.NextKeyID != "" && info.ID == p.NextKeyID:
		// This computer's own rotation finished, or was interrupted after its
		// commit point.
		next.KeyID, next.NextKeyID = info.ID, ""
	case p.Backend == "age" && !backend.AllPQ(p.Recipients) && storeIsPQ(p.DataDir):
		// Checked before a rotation is taken over: moving to post-quantum keys
		// also changes this computer's key file, which `pq adopt` does.
		return fmt.Errorf("the store key in %s does not match the one recorded for profile %q, and the store now uses post-quantum keys: it was probably moved with `xpass pq switch` on another computer; run `xpass pq adopt` here (see `xpass pq status`)", p.DataDir, a.Profile)
	case slices.Contains(info.PrevIDs, p.KeyID) || (p.NextKeyID != "" && slices.Contains(info.PrevIDs, p.NextKeyID)):
		next.KeyID, next.NextKeyID = info.ID, ""
		rotated = true
	default:
		return fmt.Errorf("the store key in %s does not match the one recorded for profile %q, and the key file does not show that it was made by someone who held the recorded key; the key file may have been replaced (if you re-created the store on purpose, remove key_id from the profile in the config file)", p.DataDir, a.Profile)
	}
	if p.KeyID != "" && info.Gen < p.RosterGen {
		return fmt.Errorf("the member list in %s is older than one this computer has already seen (change %d, seen %d): an old copy of the key file may have been put back. Ask your team; if the store was restored from a backup on purpose, remove roster_gen from the profile in the config file", p.DataDir, info.Gen, p.RosterGen)
	}

	var added, removed []string
	if !info.Legacy {
		members := info.Recipients()
		for _, m := range info.Members {
			if !slices.Contains(p.Recipients, m.Recipient) {
				added = append(added, memberLabel(p.Backend, m))
			}
		}
		for _, r := range p.Recipients {
			if !slices.Contains(members, r) {
				removed = append(removed, recipientLabel(p.Backend, r))
			}
		}
		if rotated && len(added) > 0 {
			if err := a.acceptRotation(p, added); err != nil {
				return err
			}
		}
		next.Recipients, next.RosterGen = members, info.Gen
	}

	if next.KeyID != p.KeyID || next.NextKeyID != p.NextKeyID || next.RosterGen != p.RosterGen || !slices.Equal(next.Recipients, p.Recipients) {
		cfg, err := config.Update(func(c *config.Config) error {
			cur, ok := c.Profiles[a.Profile]
			if !ok {
				return fmt.Errorf("profile %q disappeared from the config", a.Profile)
			}
			cur.KeyID, cur.NextKeyID, cur.Recipients, cur.RosterGen = next.KeyID, next.NextKeyID, next.Recipients, next.RosterGen
			c.Profiles[a.Profile] = cur
			return nil
		})
		if err != nil {
			return err
		}
		a.Cfg = cfg
	}
	// The config listed other recipients than the store's member list, and
	// the list has not changed since this computer last saw it, so this is no
	// team change: something edited config.toml (or an old copy came back).
	// Say so, because the repair is otherwise invisible.
	if drift := p.KeyID != "" && p.RosterGen != 0 && info.Gen == p.RosterGen && !rotated &&
		!info.Legacy && (len(added) > 0 || len(removed) > 0 || len(bad) > 0); drift {
		msg := fmt.Sprintf("warning: the recipients of profile %q in config.toml did not match the store's member list, and were replaced from it", a.Profile)
		if len(bad) > 0 {
			msg += " (" + strings.Join(bad, "; ") + ")"
		}
		fmt.Fprintln(a.Err, msg+". If you did not edit config.toml, find out what did.")
		return nil
	}
	if len(bad) > 0 && !info.Legacy {
		fmt.Fprintf(a.Err, "warning: the recipients of profile %q in config.toml were not valid (%s) and were replaced from the store's member list\n", a.Profile, strings.Join(bad, "; "))
	}
	if p.KeyID != "" && (len(added) > 0 || len(removed) > 0) {
		var parts []string
		for _, m := range added {
			parts = append(parts, "+ "+m)
		}
		for _, r := range removed {
			parts = append(parts, "- "+r)
		}
		fmt.Fprintf(a.Err, "Team change in profile %q: %s\n", a.Profile, strings.Join(parts, ", "))
	}
	return nil
}

// acceptRotation asks before taking over a new store key that adds people
// this computer has not seen.
func (a *App) acceptRotation(p config.Profile, added []string) error {
	ok, err := a.Prompt.Confirm(fmt.Sprintf("The store key of profile %q was replaced by someone who held the previous one, and the new member list adds %s, whom this computer has not seen. Accept the new member list?", a.Profile, strings.Join(added, ", ")))
	if errors.Is(err, prompt.ErrNotInteractive) {
		return fmt.Errorf("the store key of profile %q was replaced and the new member list adds %s; run `xpass -p %s team accept` in a terminal to review it", a.Profile, strings.Join(added, ", "), a.Profile)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("refused the new store key; nothing was changed on this computer. If nobody on your team made this change, someone else may be able to write to the store folder")
	}
	return nil
}

// memberLabel names a member for messages: "Bob (3f9a-...-17f2  age1pq1...abcdef)".
func memberLabel(backendName string, m store.Member) string {
	if m.Name == "" {
		return recipientLabel(backendName, m.Recipient)
	}
	return fmt.Sprintf("%s (%s)", m.Name, recipientLabel(backendName, m.Recipient))
}
