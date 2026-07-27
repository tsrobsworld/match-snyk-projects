package main

import (
	"fmt"
	"os"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
