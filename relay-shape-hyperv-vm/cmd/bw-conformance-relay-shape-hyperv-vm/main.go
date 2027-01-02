// Command bw-conformance-relay-shape-hyperv-vm runs the relay-shape-hyperv-vm suite against the
// release a target file names, lists the specification's requirements, and
// prints its version and the harness's.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	relayshapehypervvm "github.com/buildwarden/buildwarden-specs/relay-shape-hyperv-vm"
	"github.com/buildwarden/buildwarden-specs/relay-shape-hyperv-vm/cases"
)

func main() {
	os.Exit(command.Main(relayshapehypervvm.Spec, cases.Cases, os.Args[1:], os.Stdout, os.Stderr))
}
