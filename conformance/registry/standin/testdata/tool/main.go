// Command tool is a program that makes stand-ins, as a suite's command does,
// for the test that builds one for each platform a command is released for.
package main

import (
	"fmt"

	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
)

func main() {
	standin.Main()
	fmt.Println("no stand-in")
}
