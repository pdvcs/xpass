package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pdvcs/xpass/internal/prompt"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

type move struct{ src, dst string }

// plan works out which entries a cp/mv touches. SRC matches the entry with
// exactly that path and every entry below it ("SRC/..."), and each match is
// renamed by replacing the SRC prefix with DST.
func plan(all []string, src, dst string) ([]move, error) {
	if err := store.ValidatePath(src); err != nil {
		return nil, err
	}
	if err := store.ValidatePath(dst); err != nil {
		return nil, err
	}
	if src == dst {
		return nil, errors.New("source and destination are the same")
	}
	if strings.HasPrefix(dst, src+"/") {
		return nil, fmt.Errorf("cannot move or copy %q into itself (%q)", src, dst)
	}

	var moves []move
	for _, p := range all {
		if p == src || strings.HasPrefix(p, src+"/") {
			m := move{src: p, dst: dst + p[len(src):]}
			if err := store.ValidatePath(m.dst); err != nil {
				return nil, fmt.Errorf("%s would become %s: %w", m.src, m.dst, err)
			}
			moves = append(moves, m)
		}
	}
	if len(moves) == 0 {
		return nil, fmt.Errorf("%s: entry not found", src)
	}
	return moves, nil
}

func (a *App) transferCmd(use, short string, remove bool) *cobra.Command {
	verb, past := "copies", "Copied"
	if remove {
		verb, past = "moves", "Moved"
	}
	c := &cobra.Command{
		Use:   use + " [source] [destination]",
		Short: short,
		Long: short + `.

The source can be a single entry or a prefix: "` + use + ` work archive/work" ` + verb + `
work and everything below work/. Existing destination entries are only
overwritten after confirmation or with --force.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}
			force, _ := cmd.Flags().GetBool("force")

			all, _, err := s.List()
			if err != nil {
				return err
			}
			moves, err := plan(all, args[0], args[1])
			if err != nil {
				return err
			}

			var conflicts []string
			versions := make(map[string]string, len(moves)) // destination -> version seen
			for _, m := range moves {
				v, err := s.Version(m.dst)
				if err != nil {
					return err
				}
				versions[m.dst] = v
				if v != "" {
					conflicts = append(conflicts, m.dst)
				}
			}
			if len(conflicts) > 0 && !force {
				ok, err := a.Prompt.Confirm(fmt.Sprintf("%d existing entr%s would be overwritten (%s). Continue?",
					len(conflicts), plural(len(conflicts), "y", "ies"), preview(conflicts, 3)))
				if errors.Is(err, prompt.ErrNotInteractive) {
					return fmt.Errorf("destination already exists (%s); use --force to overwrite", preview(conflicts, 3))
				}
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("aborted; nothing was changed")
				}
			}

			// Write every destination first. A failure part way leaves the
			// sources untouched, so nothing is lost; a move deletes the
			// sources only after all copies succeeded.
			for _, m := range moves {
				data, err := s.Get(m.src)
				if err != nil {
					return fmt.Errorf("failed to read %s: %w", m.src, err)
				}
				if err := writeEntry(s, m.dst, data, versions[m.dst], force); err != nil {
					return fmt.Errorf("failed to write %s (no sources were removed): %w", m.dst, err)
				}
			}
			if remove {
				for _, m := range moves {
					if err := s.Delete(m.src); err != nil {
						return fmt.Errorf("copied, but failed to remove %s: %w", m.src, err)
					}
				}
			}

			fmt.Fprintf(cmd.OutOrStdout(), "%s %d entr%s: %s -> %s\n", past, len(moves), plural(len(moves), "y", "ies"), args[0], args[1])
			return nil
		},
	}
	c.Flags().BoolP("force", "f", false, "Overwrite existing destination entries without asking")
	return c
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func preview(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:max], ", ") + fmt.Sprintf(", and %d more", len(items)-max)
}
