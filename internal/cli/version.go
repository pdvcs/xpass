package cli

import (
	"fmt"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// Set at build time with -ldflags -X (see the Makefile). A build made with
// plain `go build` or `go install` leaves them at these defaults, and the
// version is then taken from the build information the Go toolchain embeds.
var (
	Version   = "dev"
	BuildTime = "unknown"
)

// versionString describes this build.
func versionString() string {
	bi, _ := debug.ReadBuildInfo()
	return describeVersion(Version, BuildTime, bi)
}

// describeVersion picks the best version it knows, in this order:
//
//  1. the version stamped at build time;
//  2. the module version recorded by `go install pkg@version`, or by a build in
//     a version-controlled checkout;
//  3. the commit of the checkout (marked -dirty if it has uncommitted changes);
//  4. "dev".
//
// A time is added only when it is known, and says what it is: the build time
// if one was stamped, otherwise the time of the commit.
func describeVersion(stamped, stampedTime string, bi *debug.BuildInfo) string {
	version := stamped
	var rev, commitTime string
	modified := false
	if bi != nil {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.time":
				commitTime = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
	}

	if version == "dev" && bi != nil {
		switch mv := bi.Main.Version; {
		case mv != "" && mv != "(devel)":
			version = mv
		case rev != "":
			if len(rev) > 7 {
				rev = rev[:7]
			}
			version = rev
			if modified {
				version += "-dirty"
			}
		}
	}

	switch {
	case stampedTime != "" && stampedTime != "unknown":
		return fmt.Sprintf("%s (built at %s)", version, stampedTime)
	case commitTime != "":
		return fmt.Sprintf("%s (commit of %s)", version, commitTime)
	}
	return version
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version number of xpass",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "xpass %s\n", versionString())
		},
	}
}
