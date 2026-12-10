// Package main is the REX CLI entrypoint. The CLI is written in Go (ADR-0006) and built
// as one static binary per platform with CGO_ENABLED=0 and -trimpath.
package main

import (
	"fmt"
	"os"

	"github.com/affan80/rex/packages/cli/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "rex: %v\n", err)
		os.Exit(1)
	}
}
