package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

// listPaths returns all entry paths and warns about objects that could not be read.
func listPaths(cmd *cobra.Command, s *store.Store) ([]string, error) {
	paths, unreadable, err := s.List()
	if err != nil {
		return nil, fmt.Errorf("failed to list: %w", err)
	}
	if len(unreadable) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %d object(s) could not be read and were skipped (corrupt, foreign, or tampered with)\n", len(unreadable))
	}
	missing, err := s.ReportMissing()
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %d entr%s seen before on this machine %s no longer in the store: %s\n"+
			"  They were deleted on another device, or removed by someone with access to the store folder. A copy that reappears will be refused.\n",
			len(missing), plural(len(missing), "y", "ies"), plural(len(missing), "is", "are"), preview(missing, 5))
	}
	return paths, nil
}

// matchAll returns the paths that contain every term, ignoring case, sorted.
func matchAll(paths, terms []string) []string {
	lower := make([]string, len(terms))
	for i, t := range terms {
		lower[i] = strings.ToLower(t)
	}
	var out []string
next:
	for _, p := range paths {
		lp := strings.ToLower(p)
		for _, t := range lower {
			if !strings.Contains(lp, t) {
				continue next
			}
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (a *App) findCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "find [term...]",
		Short: "Find entries by name",
		Long: `Find entries whose path contains every given term (case-insensitive).

Only names are searched. Entry contents are never decrypted, so this costs a
single unlock no matter how many entries there are. Matching paths are printed
one per line, or as a tree with --tree. The exit status is 1 if nothing matches.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}
			paths, err := listPaths(cmd, s)
			if err != nil {
				return err
			}

			matches := matchAll(paths, args)
			if len(matches) == 0 {
				return fmt.Errorf("no entries match %q", strings.Join(args, " "))
			}

			out := cmd.OutOrStdout()
			if tree, _ := cmd.Flags().GetBool("tree"); tree {
				fmt.Fprintf(out, "Search terms: %s\n", strings.Join(args, " "))
				printTree(out, buildTree(matches), "", true, true)
				return nil
			}
			for _, m := range matches {
				fmt.Fprintln(out, m)
			}
			return nil
		},
	}
	c.Flags().Bool("tree", false, "Print matches as a tree")
	return c
}
