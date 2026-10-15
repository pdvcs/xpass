package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/pdvcs/xpass/internal/entry"
	"github.com/pdvcs/xpass/internal/store"
	"github.com/spf13/cobra"
)

// DefaultMappingFile is what -F / --default-file reads. It is only ever
// opened when the user asks for it: run never looks for it on its own.
const DefaultMappingFile = ".xpass.env"

// binding maps one environment variable to an entry (and optionally a field).
type binding struct {
	name, path, field string
	source            string // "app.env:3" or "-e", for error messages
}

func (b binding) String() string {
	if b.field != "" {
		return b.path + "#" + b.field
	}
	return b.path
}

func validEnvName(n string) bool {
	if n == "" {
		return false
	}
	for i, r := range n {
		letter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_'
		digit := r >= '0' && r <= '9'
		if !letter && !(digit && i > 0) {
			return false
		}
	}
	return true
}

// parseBinding parses "NAME=path" or "NAME=path#field". Everything after the
// first "=" is the path, so there is no quoting. A '#' in a path therefore
// always starts the field name.
func parseBinding(s, source string) (binding, error) {
	name, ref, ok := strings.Cut(s, "=")
	name, ref = strings.TrimSpace(name), strings.TrimSpace(ref)
	if !ok {
		return binding{}, fmt.Errorf("%s: expected NAME=path", source)
	}
	if !validEnvName(name) {
		return binding{}, fmt.Errorf("%s: %q is not a valid environment variable name (letters, digits and '_', not starting with a digit)", source, name)
	}
	b := binding{name: name, path: ref, source: source}
	if i := strings.LastIndexByte(ref, '#'); i >= 0 {
		b.path, b.field = ref[:i], ref[i+1:]
		if err := entry.ValidateKey(b.field); err != nil {
			return binding{}, fmt.Errorf("%s: %s: %w", source, name, err)
		}
	}
	if err := store.ValidatePath(b.path); err != nil {
		return binding{}, fmt.Errorf("%s: %s: %w", source, name, err)
	}
	return b, nil
}

// parseMappingFile parses the contents of a mapping file. Blank lines and
// lines starting with '#' are ignored. A name used twice in one file is an
// error, since it is almost certainly a mistake.
func parseMappingFile(name string, data []byte) ([]binding, error) {
	var out []binding
	seen := map[string]int{}
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		b, err := parseBinding(line, fmt.Sprintf("%s:%d", name, i+1))
		if err != nil {
			return nil, err
		}
		if first, dup := seen[b.name]; dup {
			return nil, fmt.Errorf("%s: %s is already set on line %d", b.source, b.name, first)
		}
		seen[b.name] = i + 1
		out = append(out, b)
	}
	return out, nil
}

// mergeEnv returns base with the injected variables added, replacing any
// existing variable of the same name.
func mergeEnv(base []string, inject map[string]string) []string {
	overridden := func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		for n := range inject {
			if name == n || (runtime.GOOS == "windows" && strings.EqualFold(name, n)) {
				return true
			}
		}
		return false
	}
	env := make([]string, 0, len(base)+len(inject))
	for _, kv := range base {
		if !overridden(kv) {
			env = append(env, kv)
		}
	}
	for n, v := range inject {
		env = append(env, n+"="+v)
	}
	return env
}

func (a *App) runCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "run [flags] -- COMMAND [ARGS...]",
		Short: "Run a command with entries injected as environment variables",
		Long: `Decrypt entries and put them in the environment of one command, then start
it. The calling shell never holds the secrets.

Each mapping is NAME=path (the entry's password) or NAME=path#field (one field
of the entry). Mappings come from mapping files (-f, repeatable) and from -e;
-e wins over files, and later files win over earlier ones. In a file, blank
lines and lines starting with '#' are ignored.

run never looks for a mapping file by itself. -F reads ./.xpass.env, and only
that file, in the current directory; it fails if the file is missing.

Everything is decrypted before the command starts. On Linux and macOS xpass is
replaced by the command, so it keeps no copy of the secrets.`,
		Example: `  xpass run -f app.env -- ./start-app
  xpass run -F -- ./start-app
  xpass run -e APP_DB_PASSWORD=foo-app-dev/db -- ./start-app`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 || len(args) == 0 {
				return errors.New("usage: xpass run [flags] -- COMMAND [ARGS...] (the command goes after --)")
			}
			bindings, err := a.collectBindings(cmd)
			if err != nil {
				return err
			}
			if len(bindings) == 0 {
				return errors.New("nothing to inject: give -f FILE, -F or -e NAME=path")
			}
			// Fail on an unknown command before asking for a passphrase.
			prog, err := exec.LookPath(args[0])
			if err != nil {
				return err
			}

			s, err := a.store()
			if err != nil {
				return err
			}
			inject, err := a.resolveBindings(s, bindings)
			if err != nil {
				return err
			}

			base := os.Environ()
			if clean, _ := cmd.Flags().GetBool("clean-env"); clean {
				base = nil
			}
			// Release the store lock first: on Unix the next call does not return.
			a.Close()
			return a.Exec(prog, args, mergeEnv(base, inject))
		},
	}
	c.Flags().StringArrayP("file", "f", nil, "Mapping file of NAME=path lines (repeatable)")
	c.Flags().BoolP("default-file", "F", false, "Read ./"+DefaultMappingFile+" (same as -f ./"+DefaultMappingFile+")")
	c.Flags().StringArrayP("env", "e", nil, "One mapping NAME=path or NAME=path#field (repeatable, wins over files)")
	c.Flags().Bool("clean-env", false, "Start the command with an empty environment plus the mapped variables")
	return c
}

// collectBindings reads and validates every mapping. -F comes first, then -f
// files in order, then -e, so later sources win.
func (a *App) collectBindings(cmd *cobra.Command) ([]binding, error) {
	files, _ := cmd.Flags().GetStringArray("file")
	if def, _ := cmd.Flags().GetBool("default-file"); def {
		files = append([]string{"./" + DefaultMappingFile}, files...)
	}
	var out []binding
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("mapping file: %w", err)
		}
		bs, err := parseMappingFile(f, data)
		if err != nil {
			return nil, err
		}
		out = append(out, bs...)
	}
	envs, _ := cmd.Flags().GetStringArray("env")
	for _, e := range envs {
		b, err := parseBinding(e, "-e")
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// resolveBindings decrypts every entry. It returns the variables to inject,
// or an error naming the entry and variable (never a value).
func (a *App) resolveBindings(s *store.Store, bindings []binding) (map[string]string, error) {
	entries := map[string]*entry.Entry{}
	inject := map[string]string{}
	for _, b := range bindings {
		e, ok := entries[b.path]
		if !ok {
			data, err := s.Get(b.path)
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%s: %s: entry not found %q", b.source, b.name, b.path)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %s: cannot read %q: %w", b.source, b.name, b.path, err)
			}
			e = entry.Parse(data)
			entries[b.path] = e
		}
		key := b.field
		if key == "" {
			key = entry.PasswordKey
		}
		v, ok := e.Get(key)
		if !ok {
			return nil, fmt.Errorf("%s: %s: %q has no %q field", b.source, b.name, b.path, key)
		}
		if strings.ContainsAny(v, "\x00\n\r") {
			return nil, fmt.Errorf("%s: %s: the value of %s contains a newline or NUL and cannot be put in an environment variable", b.source, b.name, b)
		}
		inject[b.name] = v
	}
	return inject, nil
}
