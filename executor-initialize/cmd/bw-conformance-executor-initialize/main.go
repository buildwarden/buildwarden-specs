// Command bw-conformance-executor-initialize runs the executor-initialize
// suite against the executor a target file names, lists the specification's
// requirements, and prints its version and the harness's. The relay beside
// each guest is a copy of this program.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	executorinitialize "github.com/buildwarden/buildwarden-specs/executor-initialize"
	"github.com/buildwarden/buildwarden-specs/executor-initialize/cases"
)

func main() {
	executor.Main()
	os.Exit(command.Main(executorinitialize.Spec, cases.Cases, os.Args[1:], os.Stdout, os.Stderr))
}
