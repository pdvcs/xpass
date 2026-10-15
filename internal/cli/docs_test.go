package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// These tests keep the documentation in step with the program. They fail when
// a command or flag is added without being described in docs/user-guide.md, or
// when a link between the documents breaks.

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// walk calls fn for every visible command below root, with its path ("recipients add").
func walk(c *cobra.Command, path string, fn func(path string, c *cobra.Command)) {
	for _, sub := range c.Commands() {
		if sub.Hidden {
			continue
		}
		p := strings.TrimSpace(path + " " + sub.Name())
		fn(p, sub)
		walk(sub, p, fn)
	}
}

func TestUserGuideCoversEveryCommandAndFlag(t *testing.T) {
	guide := repoFile(t, "docs/user-guide.md")
	root := NewApp().Root()

	var missing []string
	check := func(what, needle string) {
		if !strings.Contains(guide, needle) {
			missing = append(missing, what+" "+needle)
		}
	}

	root.PersistentFlags().VisitAll(func(f *pflag.Flag) { check("global flag", "--"+f.Name) })
	walk(root, "", func(path string, c *cobra.Command) {
		check("command", path)
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if f.Name == "help" || root.PersistentFlags().Lookup(f.Name) != nil {
				return
			}
			check("flag of "+path+":", "--"+f.Name)
		})
	})

	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("docs/user-guide.md does not mention:\n  %s\nDescribe them in the guide (the README is only an overview).", strings.Join(missing, "\n  "))
	}
}

func TestUserGuideCoversEveryConfigKey(t *testing.T) {
	guide := repoFile(t, "docs/user-guide.md")
	src := repoFile(t, "internal/config/config.go")
	for _, m := range regexp.MustCompile("toml:\"([a-z_]+)").FindAllStringSubmatch(src, -1) {
		key := m[1]
		if key == "profiles" { // the table, written as [profiles.NAME]
			key = "[profiles."
		}
		if !strings.Contains(guide, key) {
			t.Errorf("config key %q is not described in docs/user-guide.md", m[1])
		}
	}
}

var (
	linkRE    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	headingRE = regexp.MustCompile(`(?m)^#{1,6} +(.+?) *$`)
	slugDrop  = regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
)

// anchors returns the GitHub-style anchors of a markdown file's headings.
func anchors(md string) map[string]bool {
	out := map[string]bool{}
	for _, m := range headingRE.FindAllStringSubmatch(md, -1) {
		out[strings.ReplaceAll(slugDrop.ReplaceAllString(strings.ToLower(m[1]), ""), " ", "-")] = true
	}
	return out
}

func TestDocumentLinksResolve(t *testing.T) {
	docs, _ := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	docs = append(docs, filepath.Join("..", "..", "README.md"))
	if len(docs) < 5 {
		t.Fatalf("expected the README and the docs, found %v", docs)
	}

	for _, doc := range docs {
		b, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		// Links inside code blocks are examples, not links.
		text = regexp.MustCompile("(?s)```.*?```").ReplaceAllString(text, "")

		for _, m := range linkRE.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			file, anchor, _ := strings.Cut(target, "#")
			dest := doc
			if file != "" {
				dest = filepath.Join(filepath.Dir(doc), file)
				if _, err := os.Stat(dest); err != nil {
					t.Errorf("%s links to %q, which does not exist", filepath.Base(doc), target)
					continue
				}
			}
			if anchor != "" && strings.HasSuffix(dest, ".md") {
				db, _ := os.ReadFile(dest)
				if !anchors(string(db))[anchor] {
					t.Errorf("%s links to %q, but %s has no such heading", filepath.Base(doc), target, filepath.Base(dest))
				}
			}
		}
	}
}

func TestReadmeStaysAnOverview(t *testing.T) {
	readme := repoFile(t, "README.md")
	if lines := strings.Count(readme, "\n"); lines > 120 {
		t.Errorf("README.md has %d lines; keep it a short overview and put detail in docs/", lines)
	}
	if !strings.Contains(readme, "docs/user-guide.md") {
		t.Error("README.md must link to docs/user-guide.md")
	}
}
