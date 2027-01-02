// Command bw-conformance-relay-shape-linux-vm runs the relay-shape-linux-vm suite against the
// release a target file names, lists the specification's requirements, and
// prints its version and the harness's.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	relayshapelinuxvm "github.com/buildwarden/buildwarden-specs/relay-shape-linux-vm"
	"github.com/buildwarden/buildwarden-specs/relay-shape-linux-vm/cases"
)

func main() {
	os.Exit(command.Main(relayshapelinuxvm.Spec, cases.Cases, os.Args[1:], os.Stdout, os.Stderr))
}
