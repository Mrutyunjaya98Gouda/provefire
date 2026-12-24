// Command provefire checks whether security alerts really go off.
package main

import (
	"fmt"
	"os"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/cli"
)

// version is set when a release is built.
var version = "0.2.0-dev"

func main() {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "provefire:", err)
		os.Exit(check.ExitUsage)
	}
	os.Exit(cli.Main(cli.Env{
		Args: os.Args[1:], In: os.Stdin, Out: os.Stdout, Err: os.Stderr,
		Getenv: os.Getenv, Version: version, Self: self, Root: "/",
	}))
}
