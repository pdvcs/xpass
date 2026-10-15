package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

type node struct {
	name     string
	children map[string]*node
}

func buildTree(paths []string) *node {
	root := &node{name: "", children: make(map[string]*node)}
	for _, p := range paths {
		parts := strings.Split(p, "/")
		curr := root
		for _, part := range parts {
			if curr.children[part] == nil {
				curr.children[part] = &node{name: part, children: make(map[string]*node)}
			}
			curr = curr.children[part]
		}
	}
	return root
}

func printTree(w io.Writer, n *node, prefix string, isLast bool, isRoot bool) {
	if !isRoot {
		connector := "├── "
		if isLast {
			connector = "└── "
		}
		fmt.Fprintf(w, "%s%s%s\n", prefix, connector, n.name)

		if isLast {
			prefix += "    "
		} else {
			prefix += "│   "
		}
	}

	var childNames []string
	for name := range n.children {
		childNames = append(childNames, name)
	}
	sort.Strings(childNames)

	for i, name := range childNames {
		printTree(w, n.children[name], prefix, i == len(childNames)-1, false)
	}
}

func (a *App) lsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List passwords",
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.store()
			if err != nil {
				return err
			}

			paths, err := listPaths(cmd, s)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Password Store (%s)\n", a.Profile)
			if len(paths) == 0 {
				return nil
			}

			printTree(out, buildTree(paths), "", true, true)
			return nil
		},
	}
}
