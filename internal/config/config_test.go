package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// isolate points every directory lookup at a fresh temp home.
func isolate(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("LocalAppData", "")
	return home
}

func TestExpandHome(t *testing.T) {
	home := isolate(t)
	for in, want := range map[string]string{
		"~":         home,
		"~/pw":      filepath.Join(home, "pw"),
		"/abs/path": "/abs/path",
		"rel/path":  "rel/path",
		"a~b":       "a~b",
		"":          "",
	} {
		got, err := ExpandHome(in)
		if err != nil || got != want {
			t.Errorf("ExpandHome(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"~root/x", "~bob"} {
		if _, err := ExpandHome(in); err == nil {
			t.Errorf("ExpandHome(%q) accepted", in)
		}
	}
}

func TestDefaultDataDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix paths")
	}
	home := isolate(t)
	got, err := DefaultDataDir("work")
	if err != nil || got != filepath.Join(home, ".local", "share", "xpass", "stores", "work") {
		t.Fatalf("DefaultDataDir = %q, %v", got, err)
	}

	xdg := filepath.Join(home, "xdg")
	t.Setenv("XDG_DATA_HOME", xdg)
	if got, _ := DefaultDataDir("work"); got != filepath.Join(xdg, "xpass", "stores", "work") {
		t.Fatalf("XDG_DATA_HOME ignored: %q", got)
	}

	t.Setenv("XDG_DATA_HOME", "relative/dir") // must be absolute per the spec
	if got, _ := DefaultDataDir("work"); !strings.HasPrefix(got, home) || strings.Contains(got, "relative") {
		t.Fatalf("relative XDG_DATA_HOME not ignored: %q", got)
	}
}

func TestLoadSaveRoundTrip(t *testing.T) {
	isolate(t)

	cfg, err := LoadConfig()
	if err != nil || len(cfg.Profiles) != 0 {
		t.Fatalf("empty load = %+v, %v", cfg, err)
	}

	cfg.Profiles["home"] = Profile{Backend: "age", Recipients: []string{"age1x"}, DataDir: "~/pw", KeyID: "abc"}
	cfg.DefaultProfile = "home"
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	got, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.DefaultProfile != "home" || got.Profiles["home"].KeyID != "abc" {
		t.Fatalf("round trip = %+v", got)
	}

	dir, _ := ConfigDir()
	if st, err := os.Stat(filepath.Join(dir, "config.toml")); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("config.toml mode/err = %v, %v", st, err)
	}
}

func TestConfigVersionRisesOnlyForPostQuantumProfiles(t *testing.T) {
	isolate(t)
	save := func(c *Config) int {
		t.Helper()
		if err := SaveConfig(c); err != nil {
			t.Fatal(err)
		}
		got, err := LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		return got.Version
	}
	cfg := &Config{Profiles: map[string]Profile{
		"old": {Backend: "age", Recipients: []string{"age1x"}},
		"gpg": {Backend: "gpg", Recipients: []string{"age1pq1-looking-gpg-id"}},
	}}
	if v := save(cfg); v != 1 {
		t.Fatalf("version without post-quantum age profiles = %d, want 1", v)
	}
	cfg.Profiles["new"] = Profile{Backend: "age", Recipients: []string{"age1pq1x"}}
	if v := save(cfg); v != 2 {
		t.Fatalf("version with a post-quantum profile = %d, want 2 (so older xpass refuses it)", v)
	}
}

func TestLoadRejectsNewerAndBrokenConfig(t *testing.T) {
	isolate(t)
	dir, _ := ConfigDir()
	os.MkdirAll(dir, 0700)
	path := filepath.Join(dir, "config.toml")

	os.WriteFile(path, []byte("version = 99\n"), 0600)
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("newer version: %v", err)
	}

	os.WriteFile(path, []byte("this is [not toml"), 0600)
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "config.toml") {
		t.Fatalf("broken file should name the path: %v", err)
	}
}

func TestGetProfile(t *testing.T) {
	home := isolate(t)
	cfg := &Config{Profiles: map[string]Profile{
		"a":     {Backend: "age", DataDir: "~/pw"},
		"nodir": {Backend: "age"},
		"user":  {Backend: "age", DataDir: "~bob/pw"},
	}}

	p, err := GetProfile(cfg, "a")
	if err != nil || p.DataDir != filepath.Join(home, "pw") {
		t.Fatalf("GetProfile(a) = %+v, %v", p, err)
	}
	if cfg.Profiles["a"].DataDir != "~/pw" {
		t.Fatal("GetProfile modified the stored profile")
	}
	for _, name := range []string{"missing", "nodir", "user"} {
		if _, err := GetProfile(cfg, name); err == nil {
			t.Errorf("GetProfile(%q) succeeded", name)
		}
	}
}

func TestValidateProfileName(t *testing.T) {
	for _, n := range []string{"default", "work", "a.b-c_d", "1"} {
		if err := ValidateProfileName(n); err != nil {
			t.Errorf("%q rejected: %v", n, err)
		}
	}
	for _, n := range []string{"", ".hidden", "-x", "../x", "a/b", "a b", "a\x00b"} {
		if err := ValidateProfileName(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestUpdateAppliesToLatestAndSerialises(t *testing.T) {
	isolate(t)

	// Many concurrent updates, each adding its own profile: none may be lost.
	const n = 12
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			_, err := Update(func(c *Config) error {
				c.Profiles[fmt.Sprintf("p%02d", i)] = Profile{Backend: "age", DataDir: "/x"}
				return nil
			})
			errs <- err
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := LoadConfig()
	if err != nil || len(cfg.Profiles) != n {
		t.Fatalf("got %d profiles, %v; want %d (lost updates)", len(cfg.Profiles), err, n)
	}
}

func TestUpdateErrorWritesNothing(t *testing.T) {
	isolate(t)
	Update(func(c *Config) error { c.Profiles["a"] = Profile{Backend: "age", DataDir: "/x"}; return nil })

	_, err := Update(func(c *Config) error {
		c.Profiles["b"] = Profile{}
		return errors.New("nope")
	})
	if err == nil {
		t.Fatal("error not returned")
	}
	cfg, _ := LoadConfig()
	if _, ok := cfg.Profiles["b"]; ok || len(cfg.Profiles) != 1 {
		t.Fatalf("failed update was saved: %+v", cfg.Profiles)
	}
}

func TestStateAndKeyPathsLiveInConfigDir(t *testing.T) {
	isolate(t)
	dir, err := ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	state, err := StatePath("work")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "state", "work.json"); state != want {
		t.Fatalf("StatePath = %s, want %s", state, want)
	}
	key, err := ProfileKeyPath("work")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "keys", "work.txt"); key != want {
		t.Fatalf("ProfileKeyPath = %s, want %s", key, want)
	}
}
