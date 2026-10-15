// Package cli implements the xpass command line: the cobra command tree and
// the App that holds the state the commands share.
//
// Commands are methods on App. They write to the cobra writers and talk to the
// user through the Prompter interface, so the whole tree can be tested without
// a terminal, a clipboard or an editor.
package cli
