// Package agent implements the per-terminal unlock: a background process that
// holds the decrypted age identity and decrypts on request, but only for
// processes started directly by the shell that was unlocked.
//
// It works on Linux and macOS (see Supported); elsewhere xpass keeps asking for
// the passphrase. The design and its limits are described in docs/agent.md.
package agent
