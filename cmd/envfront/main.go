// Command envfront is the envfront CLI.
package main

import (
	"os"

	"github.com/envfront/cli/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.DefaultApp()))
}
