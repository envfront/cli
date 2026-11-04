// Command feenv is the frontend-env CLI.
package main

import (
	"os"

	"github.com/feenv/frontend-env-cli/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.DefaultApp()))
}
