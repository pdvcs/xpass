package cli

import (
	"runtime/debug"
	"testing"
)

func info(mainVersion string, settings ...string) *debug.BuildInfo {
	bi := &debug.BuildInfo{Main: debug.Module{Version: mainVersion}}
	for i := 0; i+1 < len(settings); i += 2 {
		bi.Settings = append(bi.Settings, debug.BuildSetting{Key: settings[i], Value: settings[i+1]})
	}
	return bi
}

func TestDescribeVersion(t *testing.T) {
	const rev = "5e4e75a1b2c3d4e5f60718293a4b5c6d7e8f9012"
	cases := []struct {
		name        string
		stamped     string
		stampedTime string
		bi          *debug.BuildInfo
		want        string
	}{
		{"stamped by the Makefile", "v0.1.0", "2026-10-11T00:00:00Z", info("v9.9.9"), "v0.1.0 (built at 2026-10-11T00:00:00Z)"},
		{"stamped version wins over build info", "v0.2.0", "unknown", info("v9.9.9"), "v0.2.0"},
		{"go install pkg@version", "dev", "unknown", info("v0.1.0"), "v0.1.0"},
		{"go install of a pseudo-version", "dev", "unknown", info("v0.0.0-20261011000000-5e4e75a1b2c3"), "v0.0.0-20261011000000-5e4e75a1b2c3"},
		{"plain go build in a clean checkout", "dev", "unknown",
			info("(devel)", "vcs.revision", rev, "vcs.time", "2026-10-11T01:02:03Z", "vcs.modified", "false"),
			"5e4e75a (commit of 2026-10-11T01:02:03Z)"},
		{"plain go build with local changes", "dev", "unknown",
			info("(devel)", "vcs.revision", rev, "vcs.time", "2026-10-11T01:02:03Z", "vcs.modified", "true"),
			"5e4e75a-dirty (commit of 2026-10-11T01:02:03Z)"},
		{"module version from a checkout build is used as given", "dev", "unknown",
			info("v0.0.0-20261011010203-5e4e75a1b2c3+dirty", "vcs.time", "2026-10-11T01:02:03Z"),
			"v0.0.0-20261011010203-5e4e75a1b2c3+dirty (commit of 2026-10-11T01:02:03Z)"},
		{"a build time is never replaced by a commit time", "dev", "2026-10-11T09:00:00Z",
			info("(devel)", "vcs.revision", rev, "vcs.time", "2026-10-11T01:02:03Z"),
			"5e4e75a (built at 2026-10-11T09:00:00Z)"},
		{"no information at all", "dev", "unknown", nil, "dev"},
		{"build info without a version or vcs data", "dev", "unknown", info(""), "dev"},
		{"short revision is kept as is", "dev", "unknown", info("(devel)", "vcs.revision", "abc"), "abc"},
	}
	for _, c := range cases {
		if got := describeVersion(c.stamped, c.stampedTime, c.bi); got != c.want {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}
