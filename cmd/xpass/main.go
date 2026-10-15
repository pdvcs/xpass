// Command xpass is a password manager inspired by pass(1) that also hides the
// names of your entries. See README.md for how to use it.
package main

import "github.com/pdvcs/xpass/internal/cli"

func main() {
	cli.Execute()
}
