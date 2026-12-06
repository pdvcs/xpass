package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/pdvcs/xpass/internal/fsutil"
	"github.com/pelletier/go-toml/v2"
)

// currentConfigVersion is the newest config.toml version this xpass reads; a
// file with a higher version was written by a newer xpass and is refused
// rather than misread.
//
// Version 2 is written only once a profile has post-quantum age recipients
// (age1pq1...): xpass builds from before version 2 cannot encrypt to them and
// would fail confusingly, so the version makes them stop with a clear
// message instead. Other configs are still written as version 1.
const currentConfigVersion = 2

// configVersion returns the version to write for cfg: the lowest one that
// describes it.
func configVersion(cfg *Config) int {
	for _, p := range cfg.Profiles {
		for _, r := range p.Recipients {
			if p.Backend == "age" && strings.HasPrefix(r, "age1pq1") {
				return 2
			}
		}
	}
	return 1
}

type Config struct {
	Version        int    `toml:"version"`
	DefaultProfile string `toml:"default_profile,omitempty"`
	// Prompt chooses how passphrases are asked for: "terminal" (the default),
	// "auto" (a graphical pinentry when one is usable, otherwise the terminal)
	// or "pinentry" (always a pinentry; an error if none can be used).
	Prompt string `toml:"prompt,omitempty"`
	// PinentryProgram is the pinentry to run. If empty, the one named in
	// gpg-agent.conf is used, then the usual graphical ones.
	PinentryProgram string             `toml:"pinentry_program,omitempty"`
	Profiles        map[string]Profile `toml:"profiles"`
}

type Profile struct {
	Backend    string   `toml:"backend"`               // "gpg" or "age"
	Recipients []string `toml:"recipients"`            // Keys/Emails
	DataDir    string   `toml:"data_dir"`              // Path to data directory
	GPGProgram string   `toml:"gpg_program,omitempty"` // gpg binary to run (default "gpg")
	KeyID      string   `toml:"key_id,omitempty"`      // Fingerprint of the store key, to detect a swapped key file
	// NextKeyID is set only while the store key is being rotated; either the
	// old or the new key is accepted until the rotation finishes.
	NextKeyID string `toml:"next_key_id,omitempty"`
	// RosterGen is the newest membership generation seen in the store's key
	// file. A key file with a lower one is an old copy put back, and refused.
	RosterGen uint64 `toml:"roster_gen,omitempty"`
}

// ConfigDir returns the directory holding config.toml and the key files.
func ConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate the user config directory: %w", err)
	}
	return filepath.Join(base, "xpass"), nil
}

// DefaultDataDir returns where a new profile's store is created when --dir is
// not given: $XDG_DATA_HOME (or ~/.local/share) on Linux and macOS, and
// %LocalAppData% on Windows, followed by xpass/stores/<profile>.
func DefaultDataDir(profile string) (string, error) {
	var base string
	if runtime.GOOS == "windows" {
		base = os.Getenv("LocalAppData")
	} else if xdg := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdg) {
		base = xdg
	}
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot locate the home directory: %w", err)
		}
		if runtime.GOOS == "windows" {
			base = filepath.Join(home, "AppData", "Local")
		} else {
			base = filepath.Join(home, ".local", "share")
		}
	}
	return filepath.Join(base, "xpass", "stores", profile), nil
}

// ExpandHome expands a leading "~" or "~/" in p. Other "~user" forms are
// rejected rather than silently treated as relative paths.
func ExpandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot expand ~ in %q: %w", p, err)
		}
		return filepath.Join(home, p[1:]), nil
	}
	if strings.HasPrefix(p, "~") {
		return "", fmt.Errorf("%q: only ~ and ~/... are supported", p)
	}
	return p, nil
}

func LoadConfig() (*Config, error) {
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "config.toml")

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Config{Profiles: make(map[string]Profile)}, nil
		}
		return nil, err
	}

	var cfg Config
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch cfg.Prompt {
	case "", "terminal", "auto", "pinentry":
	default:
		return nil, fmt.Errorf("%s: unknown prompt %q (use terminal, auto or pinentry)", path, cfg.Prompt)
	}
	if cfg.Version > currentConfigVersion {
		return nil, fmt.Errorf("%s has version %d, newer than this xpass understands (%d)", path, cfg.Version, currentConfigVersion)
	}

	if cfg.Profiles == nil {
		cfg.Profiles = make(map[string]Profile)
	}
	return &cfg, nil
}

func SaveConfig(cfg *Config) error {
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.toml")

	cfg.Version = configVersion(cfg)
	data, err := toml.Marshal(cfg)
	if err != nil {
		return err
	}

	return fsutil.WriteFileAtomic(path, data)
}

// lockTimeout bounds how long Update waits for another xpass process.
var lockTimeout = 10 * time.Second

// Update changes the config file safely when several xpass processes run at
// once: it takes a lock, reads the current file, applies fn, and saves. fn
// sees the latest contents, not whatever was loaded at startup. If fn returns
// an error nothing is written. The updated config is returned.
func Update(fn func(*Config) error) (*Config, error) {
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := fsutil.AcquireLock(filepath.Join(dir, ".config.lock"), true, lockTimeout, func() {
		fmt.Fprintln(os.Stderr, "waiting for another xpass process to finish updating the config...")
	})
	if err != nil {
		return nil, err
	}
	defer lock.Release()

	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	if err := fn(cfg); err != nil {
		return nil, err
	}
	if err := SaveConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func GetProfile(cfg *Config, name string) (Profile, error) {
	p, ok := cfg.Profiles[name]
	if !ok {
		return Profile{}, fmt.Errorf("profile %q not found", name)
	}
	if p.DataDir == "" {
		return Profile{}, fmt.Errorf("profile %q has no data_dir", name)
	}
	dir, err := ExpandHome(p.DataDir)
	if err != nil {
		return Profile{}, fmt.Errorf("profile %q: %w", name, err)
	}
	p.DataDir = dir
	return p, nil
}

var profileNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ValidateProfileName rejects names that are unsafe to use in file paths.
func ValidateProfileName(name string) error {
	if !profileNameRE.MatchString(name) {
		return fmt.Errorf("invalid profile name %q: use letters, digits, '.', '_' or '-', starting with a letter or digit", name)
	}
	return nil
}

// StatePath returns where the profile's local state (the newest entry versions
// seen on this machine) is kept. It is deliberately outside the data directory,
// which may be synced.
func StatePath(profileName string) (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state", profileName+".json"), nil
}

func ProfileKeyPath(profileName string) (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "keys", profileName+".txt"), nil
}
